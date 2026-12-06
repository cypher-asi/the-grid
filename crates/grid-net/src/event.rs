use std::net::SocketAddr;

use grid_core::{DirectMessage, DirectMessageAck, SectorRequest, SectorResponse};

use crate::{Addr, OutboundRequestId, ResponseChannel, ZodeId};

/// Events produced by the [`NetworkService`](crate::NetworkService) event loop.
#[derive(Debug)]
pub enum NetworkEvent {
    /// A Zode is now connected (one connection per peer).
    PeerConnected {
        /// The handshake-authenticated peer.
        peer: ZodeId,
        /// Its remote socket address (for a relayed connection, the relay's).
        addr: SocketAddr,
    },

    /// The connection to a Zode closed.
    PeerDisconnected {
        /// The peer.
        peer: ZodeId,
    },

    /// An incoming sector request from a remote peer.
    IncomingSectorRequest {
        /// The handshake-authenticated sender.
        peer: ZodeId,
        /// The decoded request.
        request: Box<SectorRequest>,
        /// Answer with [`NetworkService::send_sector_response`](crate::NetworkService::send_sector_response).
        channel: ResponseChannel<SectorResponse>,
    },

    /// Response received for an outbound sector request.
    SectorRequestResult {
        /// The peer that answered.
        peer: ZodeId,
        /// The id returned by `send_sector_request`.
        request_id: OutboundRequestId,
        /// The decoded response.
        response: Box<SectorResponse>,
    },

    /// An outbound sector request failed.
    SectorOutboundFailure {
        /// The peer the request was sent to.
        peer: ZodeId,
        /// The id returned by `send_sector_request`.
        request_id: OutboundRequestId,
        /// Why it failed.
        error: String,
    },

    /// A verified gossip message on a subscribed topic.
    GossipMessage {
        /// The topic.
        topic: String,
        /// The message body.
        data: Vec<u8>,
        /// The signing sender (verified by its ML-DSA-87 signature; not
        /// necessarily the peer that delivered it).
        sender: ZodeId,
    },

    /// A listen address is bound (reported once per listener at start).
    ListenAddress(Addr),

    /// A relay reservation succeeded; peers reach this node at `addr`.
    RelayReserved {
        /// This node's relayed address.
        addr: Addr,
    },

    /// A relay reservation failed (it is retried with backoff).
    RelayFailed {
        /// The relay's address.
        relay: Addr,
        /// Why it failed.
        error: String,
    },

    /// An outgoing dial failed.
    ConnectionFailed {
        /// The node the address leads to.
        peer: ZodeId,
        /// The address dialed.
        addr: Addr,
        /// Why it failed.
        error: String,
    },

    /// An incoming direct message from a peer.
    IncomingDirectMessage {
        /// The handshake-authenticated sender.
        peer: ZodeId,
        /// The decoded message.
        message: DirectMessage,
        /// Answer with [`NetworkService::send_direct_ack`](crate::NetworkService::send_direct_ack).
        channel: ResponseChannel<DirectMessageAck>,
    },

    /// Response for an outbound direct message.
    DirectMessageResult {
        /// The peer that answered.
        peer: ZodeId,
        /// The id returned by `send_direct`.
        request_id: OutboundRequestId,
        /// The acknowledgement.
        response: DirectMessageAck,
    },

    /// An outbound direct message failed.
    DirectMessageFailure {
        /// The peer the message was sent to.
        peer: ZodeId,
        /// The id returned by `send_direct`.
        request_id: OutboundRequestId,
        /// Why it failed.
        error: String,
    },
}
