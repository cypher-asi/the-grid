//! Typed request/response over z2z: protocol numbers, request ids and the
//! response channel handed to the application.

use std::fmt;
use std::marker::PhantomData;

use z2z::Responder;

use crate::{NetworkError, ZodeId};

/// z2z application protocol for sector requests.
pub const PROTOCOL_SECTOR: u16 = 1;
/// z2z application protocol for direct messages.
pub const PROTOCOL_DIRECT: u16 = 2;

/// Identifies an outbound request; its result comes back as an event
/// carrying the same id.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OutboundRequestId(pub u64);

impl fmt::Display for OutboundRequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Answers one inbound request with a `T`, CBOR-encoded canonically.
///
/// Dropping it without answering sends an error response to the requester.
pub struct ResponseChannel<T> {
    responder: Responder,
    _kind: PhantomData<fn(T)>,
}

impl<T> ResponseChannel<T> {
    pub(crate) fn new(responder: Responder) -> Self {
        Self {
            responder,
            _kind: PhantomData,
        }
    }

    /// The authenticated peer that sent the request.
    pub fn peer(&self) -> ZodeId {
        self.responder.peer()
    }

    pub(crate) fn into_responder(self) -> Responder {
        self.responder
    }
}

impl<T> fmt::Debug for ResponseChannel<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResponseChannel")
            .field("responder", &self.responder)
            .finish()
    }
}

/// Encode `value` as a request or response body (canonical CBOR, at most
/// [`z2z::MAX_REQRES_BODY`] bytes).
pub(crate) fn encode_body<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, String> {
    let body = grid_core::encode_canonical(value).map_err(|e| e.to_string())?;
    if body.len() > z2z::MAX_REQRES_BODY {
        return Err(format!(
            "body of {} bytes exceeds the limit of {}",
            body.len(),
            z2z::MAX_REQRES_BODY
        ));
    }
    Ok(body)
}

/// Encode a response, failing early if it cannot be sent.
pub(crate) fn encode_response<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, NetworkError> {
    encode_body(value).map_err(NetworkError::ResponseFailed)
}
