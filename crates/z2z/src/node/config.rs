//! Node configuration. [`Default`] gives the spec constants.

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::channel::ChannelPolicy;
use crate::clock::{Clock, SystemClock};
use crate::error::Error;
use crate::limits::RateLimit;
use crate::tcp::TcpConfig;

/// Most listen addresses per node.
pub const MAX_LISTEN_ADDRS: usize = 8;
/// Upper bound for configured ban and duplicate-cache durations (keeps
/// deadline arithmetic far from overflow).
const MAX_DURATION: Duration = Duration::from_secs(7 * 24 * 3600);

/// Channel limits.
#[derive(Clone, Debug)]
pub struct ChannelConfig {
    /// Largest channel message body.
    pub max_body: usize,
    /// Accepted clock skew of a timestamp, either way (spec: 5 min).
    pub freshness: Duration,
    /// How long message ids stay in the duplicate cache (spec: 10 min;
    /// must exceed `freshness`).
    pub duplicate_ttl: Duration,
    /// Entries in the duplicate cache; when full of live entries new
    /// messages are dropped.
    pub duplicate_capacity: usize,
    /// Envelopes per connection (step 2).
    pub conn_budget: RateLimit,
    /// Envelopes per sender, node-wide (step 4).
    pub sender_budget: RateLimit,
    /// Senders tracked by the per-sender budget.
    pub max_senders: usize,
    /// Peers a received message is forwarded to (spec: 6).
    pub fanout: usize,
    /// Strikes within `strike_window` that disconnect and ban a peer
    /// (spec: 20).
    pub strike_threshold: usize,
    /// Strike window (spec: 60 s).
    pub strike_window: Duration,
    /// Channels this node may subscribe to, and channels tracked per peer.
    pub max_subscriptions: usize,
}

impl Default for ChannelConfig {
    fn default() -> Self {
        Self {
            max_body: 1024 * 1024,
            freshness: Duration::from_secs(5 * 60),
            duplicate_ttl: Duration::from_secs(10 * 60),
            duplicate_capacity: 1 << 16,
            conn_budget: RateLimit {
                burst: 200,
                per_sec: 100,
            },
            sender_budget: RateLimit {
                burst: 100,
                per_sec: 50,
            },
            max_senders: 4096,
            fanout: 6,
            strike_threshold: 20,
            strike_window: Duration::from_secs(60),
            max_subscriptions: 1024,
        }
    }
}

/// Everything [`crate::Node::start`] needs besides the signer.
#[derive(Clone)]
pub struct NodeConfig {
    /// Addresses to listen on (at most [`MAX_LISTEN_ADDRS`]; may be empty).
    pub listen: Vec<SocketAddr>,
    /// Transport limits for listeners and dials.
    pub tcp: TcpConfig,
    /// Inbound connections.
    pub max_inbound: usize,
    /// Outbound connections.
    pub max_outbound: usize,
    /// Send a keepalive after this long without sending (spec: 20 s).
    pub keepalive: Duration,
    /// Close a connection after this long without receiving (spec: 60 s).
    pub idle_timeout: Duration,
    /// Events waiting for [`crate::Node::next_event`]. Data events
    /// (requests, channel messages) are dropped when it is full.
    pub event_queue: usize,
    /// Received messages queued per protocol per connection.
    pub inbound_queue: usize,
    /// Messages queued for sending per connection.
    pub outbound_queue: usize,
    /// Default request timeout (spec: 30 s).
    pub request_timeout: Duration,
    /// Inbound requests in flight per peer (spec: 32).
    pub max_inbound_requests: usize,
    /// Outbound requests in flight per peer.
    pub max_outbound_requests: usize,
    /// Inbound request rate per peer.
    pub request_rate: RateLimit,
    /// Channel limits.
    pub channel: ChannelConfig,
    /// Caller policy hook for channel messages (step 5).
    pub policy: Option<ChannelPolicy>,
    /// Wall clock for channel timestamps.
    pub clock: Arc<dyn Clock>,
    /// Banned node ids and IPs kept at once.
    pub max_bans: usize,
    /// How long a ban lasts (spec: 10 min).
    pub ban_duration: Duration,
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self {
            listen: Vec::new(),
            tcp: TcpConfig::default(),
            max_inbound: 64,
            max_outbound: 64,
            keepalive: Duration::from_secs(20),
            idle_timeout: Duration::from_secs(60),
            event_queue: 1024,
            inbound_queue: 64,
            outbound_queue: 256,
            request_timeout: Duration::from_secs(30),
            max_inbound_requests: 32,
            max_outbound_requests: 256,
            request_rate: RateLimit {
                burst: 64,
                per_sec: 32,
            },
            channel: ChannelConfig::default(),
            policy: None,
            clock: Arc::new(SystemClock),
            max_bans: 4096,
            ban_duration: Duration::from_secs(10 * 60),
        }
    }
}

impl NodeConfig {
    pub(crate) fn validate(&self) -> Result<(), Error> {
        let c = &self.channel;
        if self.listen.len() > MAX_LISTEN_ADDRS {
            return Err(Error::Config("too many listen addresses"));
        }
        let counts = [
            self.event_queue,
            self.inbound_queue,
            self.max_inbound_requests,
            self.max_outbound_requests,
            self.max_bans,
            c.duplicate_capacity,
            c.max_senders,
            c.strike_threshold,
            c.max_subscriptions,
        ];
        if counts.contains(&0) || self.outbound_queue < 4 {
            return Err(Error::Config("queue and table sizes must be at least 1"));
        }
        if !self.request_rate.is_valid() || !c.conn_budget.is_valid() || !c.sender_budget.is_valid()
        {
            return Err(Error::Config("rate limits must be positive"));
        }
        if self.keepalive.is_zero() || self.idle_timeout <= self.keepalive {
            return Err(Error::Config("idle timeout must exceed the keepalive"));
        }
        if self.ban_duration > MAX_DURATION || c.duplicate_ttl > MAX_DURATION {
            return Err(Error::Config(
                "ban and duplicate durations are capped at 7 days",
            ));
        }
        if c.duplicate_ttl <= c.freshness {
            return Err(Error::Config(
                "duplicate TTL must outlive the freshness window",
            ));
        }
        if c.max_body > crate::MAX_MESSAGE - 1 - crate::channel::envelope::OVERHEAD {
            return Err(Error::Config("channel body limit exceeds MAX_MESSAGE"));
        }
        Ok(())
    }
}

impl fmt::Debug for NodeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeConfig")
            .field("listen", &self.listen)
            .field("tcp", &self.tcp)
            .field("max_inbound", &self.max_inbound)
            .field("max_outbound", &self.max_outbound)
            .field("request_timeout", &self.request_timeout)
            .field("channel", &self.channel)
            .field("policy", &self.policy.is_some())
            .finish_non_exhaustive()
    }
}
