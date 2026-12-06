//! Channels on protocol `0x0002`: signed envelopes, subscriptions and
//! bounded forwarding.
//!
//! z2z never encrypts channel content: in an encrypted channel the body is
//! already ciphertext. Every message is signed by its sender and checked by
//! every hop in the order of the spec (see the "Channels" section).

pub(crate) mod envelope;
mod recv;
pub(crate) mod state;

use std::fmt;
use std::sync::Arc;

use sha3::{Digest, Sha3_256};

use crate::conn::Outbound;
use crate::error::Error;
use crate::identity::NodeId;
use crate::limits::lock;
use crate::node::Node;

pub(crate) use recv::serve;

const ID_LABEL: &[u8] = b"z2z:v1:channel";

/// Channel mode; part of the channel id.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Mode {
    /// `1`: the body is ciphertext produced by the application.
    Encrypted = 1,
    /// `2`: the body is public.
    Public = 2,
}

/// `SHA3-256("z2z:v1:channel" || mode || name)`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ChannelId([u8; 32]);

impl ChannelId {
    /// Wrap raw bytes.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The raw bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for ChannelId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

impl fmt::Debug for ChannelId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ChannelId({self})")
    }
}

/// A named channel in one mode.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Channel {
    name: String,
    mode: Mode,
    id: ChannelId,
}

impl Channel {
    fn new(name: &str, mode: Mode) -> Self {
        let mut h = Sha3_256::new();
        h.update(ID_LABEL);
        h.update([mode as u8]);
        h.update(name.as_bytes());
        Self {
            name: name.to_owned(),
            mode,
            id: ChannelId(h.finalize().into()),
        }
    }

    /// A channel whose bodies are application ciphertext.
    pub fn encrypted(name: &str) -> Self {
        Self::new(name, Mode::Encrypted)
    }

    /// A channel whose bodies are public.
    pub fn public(name: &str) -> Self {
        Self::new(name, Mode::Public)
    }

    /// The channel id.
    pub fn id(&self) -> ChannelId {
        self.id
    }

    /// The mode.
    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// The name.
    pub fn name(&self) -> &str {
        &self.name
    }
}

/// What the policy hook sees of a verified channel message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelMessageMeta {
    /// The channel.
    pub channel: ChannelId,
    /// The channel mode.
    pub mode: Mode,
    /// The signing sender.
    pub sender: NodeId,
    /// The sender's timestamp (ms since the Unix epoch).
    pub timestamp_ms: u64,
    /// The peer that delivered the message.
    pub via: NodeId,
}

/// The caller's policy hook: `false` drops the message (and strikes the
/// delivering peer).
pub type ChannelPolicy = Arc<dyn Fn(&ChannelMessageMeta, &[u8]) -> bool + Send + Sync>;

impl Node {
    /// Subscribe to `channel` and announce it to every connected peer.
    /// Returns `false` if already subscribed.
    pub fn subscribe(&self, channel: &Channel) -> Result<bool, Error> {
        let shared = &self.shared;
        let mut subs = lock(&shared.channels.subs);
        if subs.contains_key(&channel.id()) {
            return Ok(false);
        }
        if subs.len() >= shared.config.channel.max_subscriptions {
            return Err(Error::Limit("channel subscriptions"));
        }
        subs.insert(channel.id(), channel.clone());
        let msg = envelope::subscription_message(true, [&channel.id()]);
        for conn in shared.conns() {
            conn.send_reliable(crate::PROTO_CHANNEL, msg.clone());
        }
        Ok(true)
    }

    /// Unsubscribe from `channel`. Returns `false` if not subscribed.
    pub fn unsubscribe(&self, channel: &Channel) -> bool {
        let shared = &self.shared;
        let mut subs = lock(&shared.channels.subs);
        if subs.remove(&channel.id()).is_none() {
            return false;
        }
        let msg = envelope::subscription_message(false, [&channel.id()]);
        for conn in shared.conns() {
            conn.send_reliable(crate::PROTO_CHANNEL, msg.clone());
        }
        true
    }

    /// Sign `body` and send it to every connected peer subscribed to
    /// `channel` (bounded by the connection limits). Returns the number of
    /// peers it was queued for; a peer whose queue is full is skipped.
    pub fn publish(&self, channel: &Channel, body: &[u8]) -> Result<usize, Error> {
        let shared = &self.shared;
        let max = shared.config.channel.max_body;
        if body.len() > max {
            return Err(Error::TooLong {
                what: "channel message body",
                max,
                got: body.len(),
            });
        }
        let draft = envelope::Draft {
            channel: channel.id(),
            mode: channel.mode() as u8,
            sender: shared.local,
            timestamp_ms: shared.config.clock.now_ms(),
            body,
        };
        let (msg, id) = envelope::seal(shared.signer.as_ref(), &draft)?;
        // Echoes of our own message are dropped as duplicates.
        let _ = lock(&shared.channels.dups).insert(id, tokio::time::Instant::now());
        let msg: Arc<[u8]> = msg.into();
        let mut sent = 0;
        for conn in shared.conns() {
            if !conn.subscribed(&channel.id()) {
                continue;
            }
            let item = Outbound::Envelope {
                msg: Arc::clone(&msg),
                sender: shared.local,
                key: Arc::clone(&shared.local_key),
            };
            if conn.send_lossy(item, shared.lossy_reserve()) {
                sent += 1;
            }
        }
        Ok(sent)
    }
}

#[cfg(test)]
mod tests;
