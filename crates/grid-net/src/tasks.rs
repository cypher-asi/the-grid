//! Background tasks: outbound requests, responses, dials and relay
//! reservations. One-shot tasks return their result through the service's
//! `JoinSet`; relay loops report through a bounded channel.

use std::sync::{Arc, Weak};
use std::time::Duration;

use grid_core::{DirectMessage, DirectMessageAck, SectorRequest, SectorResponse};
use serde::de::DeserializeOwned;
use serde::Serialize;
use tokio::sync::mpsc;
use tracing::{debug, warn};
use z2z::{Node, Responder};

use crate::reqres::{encode_body, PROTOCOL_DIRECT, PROTOCOL_SECTOR};
use crate::{Addr, NetworkEvent, OutboundRequestId, ZodeId};

/// How often a live relay reservation is renewed (the default server TTL
/// is one hour).
const RELAY_RENEW: Duration = Duration::from_secs(10 * 60);
/// How often the relay connection is checked between renewals.
const RELAY_CHECK: Duration = Duration::from_secs(2);
/// First retry delay after a failed reservation.
const RELAY_BACKOFF_MIN: Duration = Duration::from_secs(2);
/// Largest retry delay after failed reservations.
const RELAY_BACKOFF_MAX: Duration = Duration::from_secs(5 * 60);

/// What a one-shot task hands back to the service.
pub(crate) enum TaskOutput {
    /// An event for the application.
    Event(NetworkEvent),
    /// A dial succeeded at this address.
    Dialed(Addr),
    /// A dial to this node failed.
    DialFailed(ZodeId),
    /// Nothing to report.
    Nothing,
}

/// Send a typed request and decode the typed response.
async fn typed_request<Q: Serialize, R: Serialize + DeserializeOwned>(
    node: &Node,
    peer: ZodeId,
    protocol: u16,
    request: &Q,
) -> Result<R, String> {
    let body = encode_body(request)?;
    let bytes = node
        .request(peer, protocol, body)
        .await
        .map_err(|e| e.to_string())?;
    grid_core::decode_canonical(&bytes).map_err(|e| format!("malformed response: {e}"))
}

/// Run one sector request.
pub(crate) async fn sector_request(
    node: Arc<Node>,
    peer: ZodeId,
    request_id: OutboundRequestId,
    request: SectorRequest,
) -> TaskOutput {
    let result = typed_request::<_, SectorResponse>(&node, peer, PROTOCOL_SECTOR, &request).await;
    TaskOutput::Event(match result {
        Ok(response) => NetworkEvent::SectorRequestResult {
            peer,
            request_id,
            response: Box::new(response),
        },
        Err(error) => NetworkEvent::SectorOutboundFailure {
            peer,
            request_id,
            error,
        },
    })
}

/// Run one direct message.
pub(crate) async fn direct_request(
    node: Arc<Node>,
    peer: ZodeId,
    request_id: OutboundRequestId,
    message: DirectMessage,
) -> TaskOutput {
    let result = typed_request::<_, DirectMessageAck>(&node, peer, PROTOCOL_DIRECT, &message).await;
    TaskOutput::Event(match result {
        Ok(response) => NetworkEvent::DirectMessageResult {
            peer,
            request_id,
            response,
        },
        Err(error) => NetworkEvent::DirectMessageFailure {
            peer,
            request_id,
            error,
        },
    })
}

/// Send an already encoded response.
pub(crate) async fn respond(responder: Responder, body: Vec<u8>) -> TaskOutput {
    let peer = responder.peer();
    if let Err(e) = responder.respond(body).await {
        debug!(%peer, error = %e, "response not sent");
    }
    TaskOutput::Nothing
}

/// Dial `addr`. A failure is reported by the node as `DialFailed`.
pub(crate) async fn dial(node: Arc<Node>, addr: Addr) -> TaskOutput {
    match node.dial(&addr).await {
        Ok(_) => TaskOutput::Dialed(addr),
        Err(e) => {
            debug!(%addr, error = %e, "dial failed");
            TaskOutput::DialFailed(addr.node())
        }
    }
}

/// Keep a reservation on `relay`: reserve, renew periodically and after
/// the relay connection drops, and retry failures with backoff. Holds only
/// a weak reference so it never keeps the node alive.
pub(crate) async fn relay_loop(
    node: Weak<Node>,
    relay: Addr,
    events: mpsc::Sender<NetworkEvent>,
) -> TaskOutput {
    let mut backoff = RELAY_BACKOFF_MIN;
    let mut announced: Option<Addr> = None;
    loop {
        let Some(strong) = node.upgrade() else {
            return TaskOutput::Nothing;
        };
        let result = strong.reserve(&relay).await;
        drop(strong);
        let event = match result {
            Ok(addr) => {
                backoff = RELAY_BACKOFF_MIN;
                let fresh = announced.as_ref() != Some(&addr);
                announced = Some(addr.clone());
                fresh.then_some(NetworkEvent::RelayReserved { addr })
            }
            Err(e) => {
                warn!(%relay, error = %e, "relay reservation failed");
                announced = None;
                Some(NetworkEvent::RelayFailed {
                    relay: relay.clone(),
                    error: e.to_string(),
                })
            }
        };
        if let Some(event) = event {
            if events.send(event).await.is_err() {
                return TaskOutput::Nothing;
            }
        }
        if announced.is_some() {
            if !hold_reservation(&node, relay.node()).await {
                announced = None;
            }
        } else {
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(RELAY_BACKOFF_MAX);
        }
    }
}

/// Wait until the reservation needs renewing. Returns `false` if the relay
/// connection dropped (the reservation is gone).
async fn hold_reservation(node: &Weak<Node>, relay: ZodeId) -> bool {
    let deadline = tokio::time::Instant::now() + RELAY_RENEW;
    while tokio::time::Instant::now() < deadline {
        tokio::time::sleep(RELAY_CHECK).await;
        let connected = node.upgrade().is_some_and(|n| n.peers().contains(&relay));
        if !connected {
            return false;
        }
    }
    true
}
