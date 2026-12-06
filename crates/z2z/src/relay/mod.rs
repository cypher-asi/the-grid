//! Relay (protocol `0x0004`).
//!
//! A client reserves a slot on a relay over a normal z2z connection. A peer
//! asks the relay to connect it to a reserved target; the relay opens a
//! circuit and forwards opaque bytes between the two connections. The two
//! endpoints run a full z2z handshake and records inside the circuit, so the
//! relay sees only ciphertext. Messages (first byte is the kind, integers
//! big-endian, circuit ids `u64`):
//!
//! | kind | name            | direction      | body                      |
//! |------|-----------------|----------------|---------------------------|
//! | 0x01 | reserve         | client → relay | —                         |
//! | 0x02 | reserve-ok      | relay → client | ttl seconds `u32`         |
//! | 0x03 | reserve-err     | relay → client | code `u8`                 |
//! | 0x04 | connect         | client → relay | circuit, target `[32]`    |
//! | 0x05 | incoming        | relay → client | circuit, source `[32]`    |
//! | 0x06 | connect-ok      | relay → client | circuit                   |
//! | 0x07 | connect-err     | relay → client | circuit, code `u8`        |
//! | 0x08 | data-to-relay   | client → relay | circuit, 1..=MAX_DATA     |
//! | 0x09 | close-to-relay  | client → relay | circuit                   |
//! | 0x0a | data-from-relay | relay → client | circuit, 1..=MAX_DATA     |
//! | 0x0b | close-from-relay| relay → client | circuit                   |
//!
//! Circuit ids in `connect` are chosen by the client and have the top bit
//! clear; ids in `incoming` are chosen by the relay and have it set.

mod client;
#[cfg(feature = "relay-server")]
pub mod server;
mod stream;
#[cfg(all(test, feature = "relay-server"))]
mod tests;

use std::sync::Arc;

use tokio::sync::mpsc;

use crate::conn::{ConnHandle, Outbound};
use crate::error::Error;
use crate::identity::NodeId;
use crate::node::Shared;
use crate::peers::record::Reader;
use crate::PROTO_RELAY;

pub(crate) use client::{dial_relayed, reserve, ClientState};

/// Largest data chunk per message.
pub const MAX_DATA: usize = 16_000;
/// Top bit of relay-assigned circuit ids.
pub(crate) const RELAY_ID_BIT: u64 = 1 << 63;

/// Error codes of `reserve-err` and `connect-err`.
pub(crate) const CODE_UNSUPPORTED: u8 = 1;
pub(crate) const CODE_LIMIT: u8 = 2;
pub(crate) const CODE_NO_RESERVATION: u8 = 3;
#[cfg_attr(not(feature = "relay-server"), allow(dead_code))]
pub(crate) const CODE_BAD_REQUEST: u8 = 4;

/// Relay limits. The client part is always present; the server part needs
/// the `relay-server` feature.
#[derive(Clone, Debug)]
pub struct RelayConfig {
    /// Open relayed circuits this node is an endpoint of.
    pub max_circuits: usize,
    /// Inbound relayed handshakes in progress.
    pub max_pending_inbound: usize,
    /// Data chunks buffered per circuit.
    pub circuit_buffer: usize,
    /// Run a relay server with these limits (`None`: refuse reservations).
    #[cfg(feature = "relay-server")]
    pub server: Option<server::RelayServerConfig>,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            max_circuits: 64,
            max_pending_inbound: 16,
            circuit_buffer: 64,
            #[cfg(feature = "relay-server")]
            server: None,
        }
    }
}

impl RelayConfig {
    pub(crate) fn validate(&self) -> Result<(), Error> {
        if self.max_circuits == 0 || self.max_pending_inbound == 0 || self.circuit_buffer == 0 {
            return Err(Error::Config("relay limits must be at least 1"));
        }
        #[cfg(feature = "relay-server")]
        if let Some(s) = &self.server {
            s.validate()?;
        }
        Ok(())
    }
}

/// Relay state of a node.
pub(crate) struct RelayState {
    pub(crate) client: Arc<ClientState>,
    #[cfg(feature = "relay-server")]
    pub(crate) server: Option<Arc<server::ServerState>>,
}

impl RelayState {
    pub(crate) fn new(cfg: &RelayConfig) -> Self {
        Self {
            client: Arc::new(ClientState::new(cfg)),
            #[cfg(feature = "relay-server")]
            server: cfg
                .server
                .clone()
                .map(|c| Arc::new(server::ServerState::new(c))),
        }
    }
}

/// A decoded relay message.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Msg<'a> {
    Reserve,
    ReserveOk { ttl_secs: u32 },
    ReserveErr { code: u8 },
    Connect { circuit: u64, target: NodeId },
    Incoming { circuit: u64, source: NodeId },
    ConnectOk { circuit: u64 },
    ConnectErr { circuit: u64, code: u8 },
    DataToRelay { circuit: u64, bytes: &'a [u8] },
    CloseToRelay { circuit: u64 },
    DataFromRelay { circuit: u64, bytes: &'a [u8] },
    CloseFromRelay { circuit: u64 },
}

impl<'a> Msg<'a> {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(16);
        match self {
            Msg::Reserve => out.push(0x01),
            Msg::ReserveOk { ttl_secs } => {
                out.push(0x02);
                out.extend_from_slice(&ttl_secs.to_be_bytes());
            }
            Msg::ReserveErr { code } => out.extend_from_slice(&[0x03, *code]),
            Msg::Connect { circuit, target } => id_node(&mut out, 0x04, *circuit, target),
            Msg::Incoming { circuit, source } => id_node(&mut out, 0x05, *circuit, source),
            Msg::ConnectOk { circuit } => id(&mut out, 0x06, *circuit),
            Msg::ConnectErr { circuit, code } => {
                id(&mut out, 0x07, *circuit);
                out.push(*code);
            }
            Msg::DataToRelay { circuit, bytes } => {
                id(&mut out, 0x08, *circuit);
                out.extend_from_slice(bytes);
            }
            Msg::CloseToRelay { circuit } => id(&mut out, 0x09, *circuit),
            Msg::DataFromRelay { circuit, bytes } => {
                id(&mut out, 0x0a, *circuit);
                out.extend_from_slice(bytes);
            }
            Msg::CloseFromRelay { circuit } => id(&mut out, 0x0b, *circuit),
        }
        out
    }

    pub(crate) fn decode(body: &'a [u8]) -> Result<Self, Error> {
        let mut r = Reader(body);
        let kind = r.take(1)?[0];
        let msg = match kind {
            0x01 => Msg::Reserve,
            0x02 => {
                let b = r.take(4)?;
                Msg::ReserveOk {
                    ttl_secs: u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
                }
            }
            0x03 => Msg::ReserveErr {
                code: r.take(1)?[0],
            },
            0x04 => Msg::Connect {
                circuit: r.u64()?,
                target: r.node()?,
            },
            0x05 => Msg::Incoming {
                circuit: r.u64()?,
                source: r.node()?,
            },
            0x06 => Msg::ConnectOk { circuit: r.u64()? },
            0x07 => Msg::ConnectErr {
                circuit: r.u64()?,
                code: r.take(1)?[0],
            },
            0x08 | 0x0a => {
                let circuit = r.u64()?;
                let bytes = r.take(r.0.len())?;
                if bytes.is_empty() || bytes.len() > MAX_DATA {
                    return Err(Error::Protocol("bad relay data length"));
                }
                if kind == 0x08 {
                    Msg::DataToRelay { circuit, bytes }
                } else {
                    Msg::DataFromRelay { circuit, bytes }
                }
            }
            0x09 => Msg::CloseToRelay { circuit: r.u64()? },
            0x0b => Msg::CloseFromRelay { circuit: r.u64()? },
            _ => return Err(Error::Protocol("unknown relay message")),
        };
        if !r.0.is_empty() {
            return Err(Error::Protocol("trailing bytes in relay message"));
        }
        Ok(msg)
    }
}

fn id(out: &mut Vec<u8>, kind: u8, circuit: u64) {
    out.push(kind);
    out.extend_from_slice(&circuit.to_be_bytes());
}

fn id_node(out: &mut Vec<u8>, kind: u8, circuit: u64, node: &NodeId) {
    id(out, kind, circuit);
    out.extend_from_slice(node.as_bytes());
}

/// Queue a relay message on `conn`, waiting for room.
pub(crate) async fn send(conn: &ConnHandle, msg: Msg<'_>) -> Result<(), Error> {
    conn.tx
        .send(Outbound::Message {
            protocol: PROTO_RELAY,
            body: msg.encode(),
        })
        .await
        .map_err(|_| Error::Closed)
}

/// Serve inbound relay messages of one connection.
pub(crate) async fn serve(
    shared: Arc<Shared>,
    handle: ConnHandle,
    mut rx: mpsc::Receiver<Vec<u8>>,
) -> Result<(), Error> {
    while let Some(body) = rx.recv().await {
        let msg = Msg::decode(&body)?;
        match msg {
            Msg::Reserve
            | Msg::Connect { .. }
            | Msg::DataToRelay { .. }
            | Msg::CloseToRelay { .. } => server_message(&shared, &handle, msg).await?,
            _ => client::handle(&shared, &handle, msg).await?,
        }
    }
    Ok(())
}

#[cfg(feature = "relay-server")]
async fn server_message(shared: &Shared, handle: &ConnHandle, msg: Msg<'_>) -> Result<(), Error> {
    match &shared.relay.server {
        Some(s) => s.handle(shared, handle, msg).await,
        None => refuse(handle, msg).await,
    }
}

#[cfg(not(feature = "relay-server"))]
async fn server_message(_: &Shared, handle: &ConnHandle, msg: Msg<'_>) -> Result<(), Error> {
    refuse(handle, msg).await
}

/// Answer a server request on a node that is not a relay.
async fn refuse(handle: &ConnHandle, msg: Msg<'_>) -> Result<(), Error> {
    match msg {
        Msg::Reserve => {
            send(
                handle,
                Msg::ReserveErr {
                    code: CODE_UNSUPPORTED,
                },
            )
            .await
        }
        Msg::Connect { circuit, .. } => {
            send(
                handle,
                Msg::ConnectErr {
                    circuit,
                    code: CODE_UNSUPPORTED,
                },
            )
            .await
        }
        _ => Ok(()),
    }
}

/// Clean up after a connection closed.
pub(crate) fn on_conn_closed(shared: &Shared, handle: &ConnHandle) {
    #[cfg(feature = "relay-server")]
    if let Some(s) = &shared.relay.server {
        s.conn_closed(handle);
    }
    if shared.relay.client.conn_closed(handle) {
        let _ = crate::peers::refresh_own(shared);
    }
}

/// The error for a relay refusal code.
pub(crate) fn code_error(code: u8, target: NodeId) -> Error {
    match code {
        CODE_UNSUPPORTED => Error::Unsupported("the peer is not a relay"),
        CODE_LIMIT => Error::Limit("relay reservations or circuits"),
        CODE_NO_RESERVATION => Error::NotConnected(target),
        _ => Error::Protocol("relay refused the request"),
    }
}
