use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;

use crate::{Addr, NodeKey, ZodeId};

/// Decides whether a verified gossip message is accepted:
/// `(topic, sender, data) -> accept`.
///
/// It runs inside the z2z channel policy hook, after the sender signature,
/// freshness, duplicate and rate checks and before the message is delivered
/// or forwarded. Returning `false` drops the message (it is neither
/// delivered nor forwarded) and gives the delivering peer a strike; enough
/// strikes in a short window disconnect and ban that peer, so the policy
/// should reject only messages that are invalid, not merely unwanted.
pub type GossipPolicy = Arc<dyn Fn(&str, &ZodeId, &[u8]) -> bool + Send + Sync>;

/// Default number of connections kept by dialing bootstrap and known peers.
pub const DEFAULT_TARGET_PEERS: usize = 8;

/// Configuration for the Grid network layer.
#[derive(Clone)]
pub struct NetworkConfig {
    /// TCP socket addresses to listen on (at most 8). Empty: no listener;
    /// the node is then reachable only through `relays`.
    pub listen: Vec<SocketAddr>,
    /// Peers dialed while below `target_peers` (at most 64).
    pub bootstrap: Vec<Addr>,
    /// Relays (direct addresses). The service reserves a slot on each and
    /// advertises the relayed address. There is no default relay.
    pub relays: Vec<Addr>,
    /// The node identity. `None` generates a fresh key at start.
    pub key: Option<NodeKey>,
    /// Dial loopback, private and link-local addresses learned from peers
    /// (local networks and tests).
    pub allow_private_addrs: bool,
    /// Connections the node keeps by dialing bootstrap and known peers
    /// (0 disables automatic dialing).
    pub target_peers: usize,
    /// Optional gossip acceptance policy.
    pub gossip_policy: Option<GossipPolicy>,
}

impl NetworkConfig {
    /// A configuration listening on `listen`, with no peers and defaults
    /// for everything else.
    pub fn new(listen: Vec<SocketAddr>) -> Self {
        Self {
            listen,
            bootstrap: Vec::new(),
            relays: Vec::new(),
            key: None,
            allow_private_addrs: false,
            target_peers: DEFAULT_TARGET_PEERS,
            gossip_policy: None,
        }
    }

    /// Set the bootstrap peers.
    pub fn with_bootstrap_peers(mut self, peers: Vec<Addr>) -> Self {
        self.bootstrap = peers;
        self
    }

    /// Set the relays to reserve on.
    pub fn with_relays(mut self, relays: Vec<Addr>) -> Self {
        self.relays = relays;
        self
    }

    /// Use an existing identity instead of generating one.
    pub fn with_key(mut self, key: NodeKey) -> Self {
        self.key = Some(key);
        self
    }

    /// Allow dialing private and loopback addresses learned from peers.
    pub fn with_allow_private_addrs(mut self, allow: bool) -> Self {
        self.allow_private_addrs = allow;
        self
    }

    /// Set the number of connections kept by automatic dialing.
    pub fn with_target_peers(mut self, target: usize) -> Self {
        self.target_peers = target;
        self
    }

    /// Install a gossip acceptance policy.
    pub fn with_gossip_policy(mut self, policy: GossipPolicy) -> Self {
        self.gossip_policy = Some(policy);
        self
    }
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self::new(Vec::new())
    }
}

impl fmt::Debug for NetworkConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetworkConfig")
            .field("listen", &self.listen)
            .field("bootstrap", &self.bootstrap)
            .field("relays", &self.relays)
            .field("key", &self.key)
            .field("allow_private_addrs", &self.allow_private_addrs)
            .field("target_peers", &self.target_peers)
            .field("gossip_policy", &self.gossip_policy.is_some())
            .finish()
    }
}
