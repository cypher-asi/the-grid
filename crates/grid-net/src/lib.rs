#![forbid(unsafe_code)]
//! Grid network layer: a thin typed API over the [`z2z`] post-quantum
//! transport.
//!
//! z2z carries opaque bytes over ML-KEM-1024 + ML-DSA-87 authenticated
//! TCP connections (directly or through a relay). This crate adds the Grid
//! types on top:
//!
//! - **Sector requests** ([`grid_core::SectorRequest`] /
//!   [`grid_core::SectorResponse`]) on z2z request/response, application
//!   protocol [`PROTOCOL_SECTOR`].
//! - **Direct messages** ([`grid_core::DirectMessage`] /
//!   [`grid_core::DirectMessageAck`]) on application protocol
//!   [`PROTOCOL_DIRECT`].
//! - **Gossip topics** on z2z public channels, with an optional
//!   [`GossipPolicy`] run before delivery and forwarding.
//!
//! Every body is canonical CBOR ([`grid_core::encode_canonical`] /
//! [`grid_core::decode_canonical`]); a malformed inbound body gets an error
//! response. Request and response bodies may be up to
//! [`z2z::MAX_REQRES_BODY`] bytes (about 4 MiB: a batch of about ten proved
//! entries). Every request and gossip sender is the authenticated ML-DSA
//! identity of the remote node; there is no anonymous traffic.
//!
//! There is no built-in bootstrap or relay address: both come from
//! [`NetworkConfig`].
//!
//! # Usage
//!
//! ```rust,no_run
//! # async fn example() -> Result<(), grid_net::NetworkError> {
//! let listen = vec!["0.0.0.0:3690".parse().expect("socket address")];
//! let mut svc = grid_net::NetworkService::new(grid_net::NetworkConfig::new(listen)).await?;
//! svc.subscribe("prog/abc123")?;
//! while let Some(event) = svc.next_event().await {
//!     // handle event
//! }
//! # Ok(())
//! # }
//! ```

mod config;
mod error;
mod event;
mod identity;
mod inbound;
mod peers;
mod reqres;
mod service;
mod tasks;

pub use config::{GossipPolicy, NetworkConfig, DEFAULT_TARGET_PEERS};
pub use error::NetworkError;
pub use event::NetworkEvent;
pub use identity::NodeKey;
pub use reqres::{OutboundRequestId, ResponseChannel, PROTOCOL_DIRECT, PROTOCOL_SECTOR};
pub use service::NetworkService;
pub use z2z::{Addr, Host, MAX_REQRES_BODY};

/// Largest gossip message body (2 MiB; z2z's default is 1 MiB). A Zephyr
/// proposal carries up to 8 spend proofs (about 1.7 MiB) plus the
/// proposer's ML-DSA-87 key and signature (about 7 KiB); a finality
/// certificate carries about 7.3 KiB per signer.
pub const MAX_GOSSIP_BODY: usize = 2 * 1024 * 1024;

/// A Zode's identity on the network: the fingerprint of its ML-DSA-87 key.
pub type ZodeId = z2z::NodeId;

/// The human-readable prefix for Zode ids.
const ZODE_ID_PREFIX: &str = "Zx";
const SCHEME: &str = "z2z://";
const RELAY_MARK: &str = "relay/";

/// Format a [`ZodeId`] for display: `Zx` followed by 64 lowercase hex
/// digits. The prefix is display-only; addresses use bare hex.
pub fn format_zode_id(id: &ZodeId) -> String {
    format!("{ZODE_ID_PREFIX}{id}")
}

/// Parse a Zode id, with or without the `Zx` prefix.
pub fn parse_zode_id(s: &str) -> Result<ZodeId, NetworkError> {
    let raw = s.strip_prefix(ZODE_ID_PREFIX).unwrap_or(s);
    raw.parse()
        .map_err(|e: z2z::Error| NetworkError::InvalidZodeId(e.to_string()))
}

/// Parse a `z2z://` address. Node ids inside it may carry the display-only
/// `Zx` prefix: `z2z://Zx<id>@host:port` and
/// `z2z://Zx<target>@relay/Zx<relay>@host:port` are accepted.
pub fn parse_addr(s: &str) -> Result<Addr, NetworkError> {
    let s = s.trim();
    let normalized = match s.strip_prefix(SCHEME) {
        Some(rest) => {
            let rest = rest.strip_prefix(ZODE_ID_PREFIX).unwrap_or(rest);
            let rest = rest.replacen(
                &format!("@{RELAY_MARK}{ZODE_ID_PREFIX}"),
                &format!("@{RELAY_MARK}"),
                1,
            );
            format!("{SCHEME}{rest}")
        }
        None => s.to_owned(),
    };
    normalized
        .parse()
        .map_err(|e: z2z::Error| NetworkError::InvalidAddr(e.to_string()))
}
