//! Request/response on protocol `0x0001`.
//!
//! Wire: `kind (0 request, 1 response, 2 error) || id (u64 BE) ||
//! app protocol (u16 BE) || body`. An error body is one refusal code. The
//! sender of a request is always the handshake-authenticated peer.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot, OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

use crate::conn::{ConnHandle, Outbound};
use crate::error::Error;
use crate::identity::NodeId;
use crate::limits::{lock, TokenBucket};
use crate::node::{Event, Node, Shared};
use crate::{MAX_MESSAGE, PROTO_REQRES};

const KIND_REQUEST: u8 = 0;
const KIND_RESPONSE: u8 = 1;
const KIND_ERROR: u8 = 2;
/// `kind || id || app protocol`.
const HEADER_LEN: usize = 1 + 8 + 2;
/// Largest request or response body.
pub const MAX_REQRES_BODY: usize = MAX_MESSAGE - HEADER_LEN;

/// Why a peer refused a request (the code of an error response).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// `0`: the application declined or dropped the request.
    Declined,
    /// `1`: too many requests from this peer in flight.
    Busy,
    /// `2`: this peer exceeded its request rate.
    RateLimited,
    /// `3`: the node could not queue the request for the application.
    Overloaded,
    /// Any other code.
    Other(u8),
}

impl Refusal {
    fn code(self) -> u8 {
        match self {
            Self::Declined => 0,
            Self::Busy => 1,
            Self::RateLimited => 2,
            Self::Overloaded => 3,
            Self::Other(c) => c,
        }
    }

    fn from_code(code: u8) -> Self {
        match code {
            0 => Self::Declined,
            1 => Self::Busy,
            2 => Self::RateLimited,
            3 => Self::Overloaded,
            c => Self::Other(c),
        }
    }
}

fn encode(kind: u8, id: u64, protocol: u16, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + body.len());
    out.push(kind);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&protocol.to_be_bytes());
    out.extend_from_slice(body);
    out
}

struct Header {
    kind: u8,
    id: u64,
    protocol: u16,
}

/// Split a message into its header and body (the body stays in `msg`).
fn decode(msg: &mut Vec<u8>) -> Result<Header, Error> {
    if msg.len() < HEADER_LEN {
        return Err(Error::Protocol("request/response message too short"));
    }
    let kind = msg[0];
    if kind > KIND_ERROR {
        return Err(Error::Protocol("unknown request/response kind"));
    }
    let mut id = [0u8; 8];
    id.copy_from_slice(&msg[1..9]);
    let protocol = u16::from_be_bytes([msg[9], msg[10]]);
    msg.drain(..HEADER_LEN);
    Ok(Header {
        kind,
        id: u64::from_be_bytes(id),
        protocol,
    })
}

type ResponseRx = oneshot::Receiver<Result<Vec<u8>, Error>>;

struct Pending {
    protocol: u16,
    tx: oneshot::Sender<Result<Vec<u8>, Error>>,
}

/// Per-connection request state.
pub(crate) struct ReqresState {
    next_id: AtomicU64,
    pending: Mutex<HashMap<u64, Pending>>,
    max_pending: usize,
    inflight: Arc<Semaphore>,
}

impl ReqresState {
    pub(crate) fn new(max_inbound: usize, max_pending: usize) -> Self {
        Self {
            next_id: AtomicU64::new(0),
            pending: Mutex::new(HashMap::new()),
            max_pending,
            inflight: Arc::new(Semaphore::new(max_inbound)),
        }
    }

    fn register(&self, protocol: u16) -> Result<(PendingGuard<'_>, ResponseRx), Error> {
        let mut pending = lock(&self.pending);
        if pending.len() >= self.max_pending {
            return Err(Error::Limit("requests in flight to this peer"));
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        pending.insert(id, Pending { protocol, tx });
        Ok((PendingGuard { state: self, id }, rx))
    }

    /// Hand a response to its waiter. Unknown ids (late answers) are ignored.
    fn complete(&self, h: &Header, result: Result<Vec<u8>, Error>) -> Result<(), Error> {
        let Some(p) = lock(&self.pending).remove(&h.id) else {
            return Ok(());
        };
        if p.protocol != h.protocol {
            let _ =
                p.tx.send(Err(Error::Protocol("response protocol mismatch")));
            return Err(Error::Protocol("response protocol mismatch"));
        }
        let _ = p.tx.send(result);
        Ok(())
    }

    /// Fail every outstanding request (the connection closed).
    pub(crate) fn fail_all(&self) {
        lock(&self.pending).clear();
    }
}

/// Removes a pending request when the caller stops waiting.
struct PendingGuard<'a> {
    state: &'a ReqresState,
    id: u64,
}

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        lock(&self.state.pending).remove(&self.id);
    }
}

/// Answers one inbound request. Dropping it without calling
/// [`Responder::respond`] sends an error response ([`Refusal::Declined`]).
/// It holds one of the peer's in-flight slots until it is used or dropped.
pub struct Responder {
    peer: NodeId,
    protocol: u16,
    id: u64,
    tx: mpsc::Sender<Outbound>,
    refusal: Option<Refusal>,
    _permit: OwnedSemaphorePermit,
}

impl Responder {
    /// The authenticated peer that sent the request.
    pub fn peer(&self) -> NodeId {
        self.peer
    }

    /// The application protocol of the request.
    pub fn protocol(&self) -> u16 {
        self.protocol
    }

    /// Send the response (at most [`MAX_REQRES_BODY`] bytes).
    pub async fn respond(mut self, body: Vec<u8>) -> Result<(), Error> {
        if body.len() > MAX_REQRES_BODY {
            return Err(Error::TooLong {
                what: "response body",
                max: MAX_REQRES_BODY,
                got: body.len(),
            });
        }
        self.refusal = None;
        let msg = encode(KIND_RESPONSE, self.id, self.protocol, &body);
        let item = Outbound::Message {
            protocol: PROTO_REQRES,
            body: msg,
        };
        self.tx.send(item).await.map_err(|_| Error::Closed)
    }
}

impl Drop for Responder {
    fn drop(&mut self) {
        if let Some(r) = self.refusal {
            let body = encode(KIND_ERROR, self.id, self.protocol, &[r.code()]);
            let _ = self.tx.try_send(Outbound::Message {
                protocol: PROTO_REQRES,
                body,
            });
        }
    }
}

impl std::fmt::Debug for Responder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Responder")
            .field("peer", &self.peer)
            .field("protocol", &self.protocol)
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// Serve one connection's request/response queue.
pub(crate) async fn serve(
    shared: Arc<Shared>,
    conn: ConnHandle,
    mut rx: mpsc::Receiver<Vec<u8>>,
) -> Result<(), Error> {
    let mut bucket = TokenBucket::new(shared.config.request_rate, Instant::now());
    while let Some(mut msg) = rx.recv().await {
        let h = decode(&mut msg)?;
        match h.kind {
            KIND_REQUEST => on_request(&shared, &conn, &mut bucket, &h, msg).await?,
            KIND_RESPONSE => conn.reqres.complete(&h, Ok(msg))?,
            _ => {
                let [code] = msg.as_slice() else {
                    return Err(Error::Protocol("error response must be one byte"));
                };
                let refusal = Refusal::from_code(*code);
                conn.reqres.complete(&h, Err(Error::Refused(refusal)))?
            }
        }
    }
    Ok(())
}

async fn on_request(
    shared: &Shared,
    conn: &ConnHandle,
    bucket: &mut TokenBucket,
    h: &Header,
    body: Vec<u8>,
) -> Result<(), Error> {
    if !bucket.take(Instant::now()) {
        return refuse(conn, h, Refusal::RateLimited).await;
    }
    let Ok(permit) = Arc::clone(&conn.reqres.inflight).try_acquire_owned() else {
        return refuse(conn, h, Refusal::Busy).await;
    };
    let responder = Responder {
        peer: conn.peer,
        protocol: h.protocol,
        id: h.id,
        tx: conn.tx.clone(),
        refusal: Some(Refusal::Declined),
        _permit: permit,
    };
    let event = Event::InboundRequest {
        peer: conn.peer,
        protocol: h.protocol,
        body,
        responder,
    };
    if let Some(Event::InboundRequest { mut responder, .. }) = shared.emit_data(event) {
        responder.refusal = Some(Refusal::Overloaded);
    }
    Ok(())
}

async fn refuse(conn: &ConnHandle, h: &Header, r: Refusal) -> Result<(), Error> {
    let body = encode(KIND_ERROR, h.id, h.protocol, &[r.code()]);
    let item = Outbound::Message {
        protocol: PROTO_REQRES,
        body,
    };
    conn.tx.send(item).await.map_err(|_| Error::Closed)
}

impl Node {
    /// Send a request to a connected peer and wait for the response, with
    /// the configured request timeout.
    pub async fn request(
        &self,
        peer: NodeId,
        protocol: u16,
        body: Vec<u8>,
    ) -> Result<Vec<u8>, Error> {
        let timeout = self.shared.config.request_timeout;
        self.request_with_timeout(peer, protocol, body, timeout)
            .await
    }

    /// [`Node::request`] with an explicit timeout.
    ///
    /// Errors: [`Error::NotConnected`], [`Error::Limit`] when too many
    /// requests to this peer are in flight, [`Error::Timeout`],
    /// [`Error::Refused`] for an error response and [`Error::Closed`] when
    /// the connection closes first.
    pub async fn request_with_timeout(
        &self,
        peer: NodeId,
        protocol: u16,
        body: Vec<u8>,
        timeout: Duration,
    ) -> Result<Vec<u8>, Error> {
        if body.len() > MAX_REQRES_BODY {
            return Err(Error::TooLong {
                what: "request body",
                max: MAX_REQRES_BODY,
                got: body.len(),
            });
        }
        let conn = self.shared.conn(&peer).ok_or(Error::NotConnected(peer))?;
        let (guard, rx) = conn.reqres.register(protocol)?;
        let item = Outbound::Message {
            protocol: PROTO_REQRES,
            body: encode(KIND_REQUEST, guard.id, protocol, &body),
        };
        let exchange = async {
            conn.tx.send(item).await.map_err(|_| Error::Closed)?;
            rx.await.map_err(|_| Error::Closed)?
        };
        tokio::time::timeout(timeout, exchange)
            .await
            .map_err(|_| Error::Timeout("request"))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_round_trip() {
        let mut msg = encode(KIND_ERROR, 0x0102_0304_0506_0708, 0xabcd, &[2]);
        assert_eq!(msg[..11], [2, 1, 2, 3, 4, 5, 6, 7, 8, 0xab, 0xcd]);
        let h = decode(&mut msg).unwrap();
        assert_eq!(
            (h.kind, h.id, h.protocol),
            (2, 0x0102_0304_0506_0708, 0xabcd)
        );
        assert_eq!(msg, [2]);
        assert!(decode(&mut vec![0; 10]).is_err());
        assert!(decode(&mut vec![3; 11]).is_err());
        for code in 0..=255u8 {
            assert_eq!(Refusal::from_code(code).code(), code);
        }
    }

    #[test]
    fn pending_is_bounded_and_cleaned_up() {
        let state = ReqresState::new(1, 2);
        let a = state.register(1).unwrap();
        let _b = state.register(1).unwrap();
        assert!(matches!(state.register(1), Err(Error::Limit(_))));
        drop(a);
        assert!(state.register(1).is_ok());
    }
}
