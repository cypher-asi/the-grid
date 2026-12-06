//! Mapping z2z node events to [`NetworkEvent`]s.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use grid_core::{DirectMessage, SectorRequest};
use tracing::debug;
use z2z::{ChannelId, ChannelPolicy, Event, Mode, Responder};

use crate::reqres::{PROTOCOL_DIRECT, PROTOCOL_SECTOR};
use crate::{GossipPolicy, NetworkEvent, ResponseChannel, ZodeId};

/// Subscribed topics by public channel id. Bounded by the z2z subscription
/// limit: a topic is inserted only after the node accepted the
/// subscription.
#[derive(Clone, Default)]
pub(crate) struct Topics(Arc<Mutex<HashMap<ChannelId, String>>>);

impl Topics {
    fn map(&self) -> MutexGuard<'_, HashMap<ChannelId, String>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn insert(&self, id: ChannelId, topic: &str) {
        self.map().insert(id, topic.to_owned());
    }

    pub(crate) fn remove(&self, id: &ChannelId) {
        self.map().remove(id);
    }

    pub(crate) fn get(&self, id: &ChannelId) -> Option<String> {
        self.map().get(id).cloned()
    }
}

/// Wrap a [`GossipPolicy`] as the z2z channel policy hook. Messages on
/// channels that are not a subscribed public topic are rejected.
pub(crate) fn channel_policy(topics: Topics, policy: GossipPolicy) -> ChannelPolicy {
    Arc::new(move |meta, body| {
        if meta.mode != Mode::Public {
            return false;
        }
        match topics.get(&meta.channel) {
            Some(topic) => policy(&topic, &meta.sender, body),
            None => false,
        }
    })
}

/// Turn an inbound request into an event, or answer it with an error
/// (by dropping the responder) when its protocol or body is unknown.
pub(crate) fn inbound_request(
    peer: ZodeId,
    protocol: u16,
    body: &[u8],
    responder: Responder,
) -> Option<NetworkEvent> {
    match protocol {
        PROTOCOL_SECTOR => match grid_core::decode_canonical::<SectorRequest>(body) {
            Ok(request) => Some(NetworkEvent::IncomingSectorRequest {
                peer,
                request: Box::new(request),
                channel: ResponseChannel::new(responder),
            }),
            Err(e) => reject(peer, protocol, &e.to_string()),
        },
        PROTOCOL_DIRECT => match grid_core::decode_canonical::<DirectMessage>(body) {
            Ok(message) => Some(NetworkEvent::IncomingDirectMessage {
                peer,
                message,
                channel: ResponseChannel::new(responder),
            }),
            Err(e) => reject(peer, protocol, &e.to_string()),
        },
        _ => reject(peer, protocol, "unknown protocol"),
    }
}

fn reject(peer: ZodeId, protocol: u16, why: &str) -> Option<NetworkEvent> {
    debug!(%peer, protocol, why, "inbound request rejected");
    None
}

/// The peer whose activity an event shows, if any.
pub(crate) fn active_peer(event: &Event) -> Option<ZodeId> {
    match event {
        Event::InboundRequest { peer, .. } => Some(*peer),
        Event::ChannelMessage { via, .. } => Some(*via),
        _ => None,
    }
}

/// Map a node event (connection bookkeeping is done by the caller).
pub(crate) fn map_event(event: Event, topics: &Topics) -> Option<NetworkEvent> {
    match event {
        Event::PeerConnected { peer, addr } => Some(NetworkEvent::PeerConnected { peer, addr }),
        Event::PeerDisconnected { peer } => Some(NetworkEvent::PeerDisconnected { peer }),
        Event::InboundRequest {
            peer,
            protocol,
            body,
            responder,
        } => inbound_request(peer, protocol, &body, responder),
        Event::ChannelMessage {
            channel,
            sender,
            body,
            ..
        } => topics
            .get(&channel)
            .map(|topic| NetworkEvent::GossipMessage {
                topic,
                data: body,
                sender,
            }),
        Event::DialFailed { addr, error } => Some(NetworkEvent::ConnectionFailed {
            peer: addr.node(),
            addr,
            error: error.to_string(),
        }),
    }
}
