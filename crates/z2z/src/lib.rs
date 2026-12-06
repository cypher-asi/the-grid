//! z2z: the GRID's post-quantum transport.
//!
//! Implements `docs/spec/v0.3.0/z2z.md`: node identities (ML-DSA-87
//! fingerprints), `z2z://` addresses, the four-message ML-KEM-1024 +
//! ML-DSA-87 handshake, ChaCha20-Poly1305 records with counter nonces and
//! rekeying, and one TCP transport; on top of those, [`Node`] runs one task
//! group per connection with keepalives, request/response with timeouts and
//! per-peer limits, and signed channel messages with bounded forwarding,
//! strikes and bans, signed peer records with peer exchange, a bounded peer
//! store and dial backoff, and relayed connections (the relay server behind
//! the `relay-server` feature). Every buffer, queue, cache and length is
//! hard-bounded.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod addr;
pub mod channel;
pub mod clock;
mod conn;
mod crypto;
pub mod error;
pub mod handshake;
pub mod identity;
mod limits;
pub mod node;
pub mod peers;
pub mod record;
pub mod relay;
mod reqres;
pub mod tcp;

use std::time::Duration;

pub use addr::{Addr, Host};
pub use channel::{Channel, ChannelId, ChannelMessageMeta, ChannelPolicy, Mode};
pub use clock::{Clock, SystemClock};
pub use error::Error;
pub use handshake::{initiate, respond, Session};
pub use identity::{verify, LocalSigner, NodeId, Signer};
pub use limits::RateLimit;
pub use node::{ChannelConfig, Event, Node, NodeConfig, PeersConfig};
pub use peers::record::PeerRecord;
pub use peers::store::{Backoff, Inserted, PeerStore};
pub use record::{RecordReader, RecordWriter, RekeyLimits};
#[cfg(feature = "relay-server")]
pub use relay::server::RelayServerConfig;
pub use relay::RelayConfig;
pub use reqres::{Refusal, Responder, MAX_REQRES_BODY};
pub use tcp::{dial, dial_with, BoxRead, BoxWrite, Connection, Listener, TcpConfig};

/// Suite 1: ML-KEM-1024 + ML-DSA-87 + HKDF-SHA-512 + ChaCha20-Poly1305.
pub const SUITE_V1: u8 = 1;
/// Maximum plaintext per record (protocol, flags and body), in bytes.
pub const MAX_FRAME: usize = 16 * 1024;
/// Maximum reassembled message body, in bytes.
pub const MAX_MESSAGE: usize = 4 * 1024 * 1024;
/// Maximum length of one handshake message, in bytes.
pub const MAX_HANDSHAKE_MESSAGE: usize = 16 * 1024;
/// Deadline for a whole handshake.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Concurrent inbound handshakes per listener.
pub const MAX_PENDING_HANDSHAKES: usize = 64;
/// Inbound handshakes allowed per remote IP per [`HANDSHAKE_RATE_WINDOW`].
pub const HANDSHAKES_PER_IP: u32 = 8;
/// Window of the per-IP handshake rate limit.
pub const HANDSHAKE_RATE_WINDOW: Duration = Duration::from_secs(10);
/// Records per direction key before a rekey (`REKEY_AFTER`, records).
pub const REKEY_AFTER_RECORDS: u64 = 1 << 20;
/// Ciphertext bytes per direction key before a rekey (`REKEY_AFTER`, bytes).
pub const REKEY_AFTER_BYTES: u64 = 1 << 30;

/// Protocol number: control (rekey, keepalive, close).
pub const PROTO_CONTROL: u16 = 0x0000;
/// Protocol number: request/response.
pub const PROTO_REQRES: u16 = 0x0001;
/// Protocol number: channel messages.
pub const PROTO_CHANNEL: u16 = 0x0002;
/// Protocol number: peer exchange.
pub const PROTO_PEERS: u16 = 0x0003;
/// Protocol number: relay.
pub const PROTO_RELAY: u16 = 0x0004;
