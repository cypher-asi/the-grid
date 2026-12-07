//! The gossip pre-check installed as [`grid_net::NetworkConfig::gossip_policy`].
//!
//! It runs inside the z2z channel policy hook, before a message is
//! delivered or forwarded, so it must stay cheap: it decodes the
//! [`GossipSectorAppend`] and verifies its ML-DSA-87 writer signature
//! (about a millisecond), nothing more. Shape proofs and the write policy
//! are checked later, off the event loop (see [`crate::offload`]).
//!
//! Topics claimed by a service gossip handler (Zephyr) carry service
//! messages, not sector appends; the service validates those itself, so the
//! policy accepts them.

use std::sync::{Arc, RwLock};

use grid_core::GossipSectorAppend;
use grid_net::GossipPolicy;
use grid_service::ServiceGossipHandler;

/// The gossip handlers of the running services, shared with the policy.
///
/// `None` until the services have started: during that window a message
/// that is not a sector append is let through (it may belong to a service
/// that is still starting), while a sector append is always checked.
#[derive(Clone, Default)]
pub(crate) struct ServiceTopicHandlers(Arc<RwLock<Option<HandlerList>>>);

type HandlerList = Vec<Arc<dyn ServiceGossipHandler>>;

impl ServiceTopicHandlers {
    /// Replace the handler snapshot (after services start or stop).
    pub(crate) fn set(&self, handlers: HandlerList) {
        if let Ok(mut guard) = self.0.write() {
            *guard = Some(handlers);
        }
    }

    /// `Some(true)` when a service handles `topic`, `Some(false)` when none
    /// does, `None` before the services have started.
    fn claims(&self, topic: &str) -> Option<bool> {
        let guard = self.0.read().ok()?;
        guard
            .as_ref()
            .map(|handlers| handlers.iter().any(|h| h.handles_topic(topic)))
    }
}

/// Build the policy: accept service topics, and accept a sector append only
/// when it is on its program's topic and its writer signature verifies.
pub(crate) fn sector_gossip_policy(
    handlers: ServiceTopicHandlers,
    inner: Option<GossipPolicy>,
) -> GossipPolicy {
    Arc::new(move |topic, sender, data| {
        accept(&handlers, topic, data) && inner.as_ref().is_none_or(|p| p(topic, sender, data))
    })
}

fn accept(handlers: &ServiceTopicHandlers, topic: &str, data: &[u8]) -> bool {
    let claimed = handlers.claims(topic);
    if claimed == Some(true) {
        return true;
    }
    match grid_core::decode_canonical::<GossipSectorAppend>(data) {
        Ok(msg) => writer_valid(topic, &msg),
        // Not a sector append on a topic no service claims: invalid once
        // the services are known.
        Err(_) => claimed.is_none(),
    }
}

/// The append is on its program's topic and carries a valid writer
/// signature.
pub(crate) fn writer_valid(topic: &str, msg: &GossipSectorAppend) -> bool {
    if grid_core::program_topic(&msg.program_id) != topic {
        return false;
    }
    let Some(writer) = &msg.writer else {
        return false;
    };
    grid_crypto::verify_append(
        writer,
        &msg.program_id,
        &msg.sector_id,
        msg.mode,
        &msg.payload,
    )
    .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local_writer::NodeAppendSigner;
    use grid_core::{ChannelMode, ProgramId, SectorId};
    use grid_net::{NodeKey, ZodeId};

    struct Handler(&'static str);

    #[async_trait::async_trait]
    impl ServiceGossipHandler for Handler {
        fn handles_topic(&self, topic: &str) -> bool {
            topic == self.0
        }

        async fn on_gossip(&self, _topic: &str, _data: &[u8], _sender: Option<String>) {}
    }

    fn signed_append(key: &NodeKey, entry: &[u8]) -> GossipSectorAppend {
        let program_id = ProgramId::from([3; 32]);
        let sector_id = SectorId::from_bytes(vec![4; 32]);
        let writer = grid_crypto::sign_append(
            &NodeAppendSigner::new(key),
            &program_id,
            &sector_id,
            ChannelMode::Encrypted,
            entry,
        )
        .expect("sign");
        GossipSectorAppend {
            program_id,
            sector_id,
            index: 0,
            payload: entry.to_vec(),
            shape_proof: None,
            mode: ChannelMode::Encrypted,
            writer: Some(writer),
        }
    }

    fn run(policy: &GossipPolicy, topic: &str, msg: &GossipSectorAppend) -> bool {
        let data = grid_core::encode_canonical(msg).expect("encode");
        policy(topic, &ZodeId::from_bytes([0; 32]), &data)
    }

    #[test]
    fn accepts_valid_and_rejects_forged_appends() {
        let key = NodeKey::from_seed(&[9; 32]);
        let policy = sector_gossip_policy(ServiceTopicHandlers::default(), None);
        let msg = signed_append(&key, b"entry");
        let topic = grid_core::program_topic(&msg.program_id);
        assert!(run(&policy, &topic, &msg));

        let mut tampered = msg.clone();
        tampered.payload = b"other".to_vec();
        assert!(!run(&policy, &topic, &tampered));

        let mut unsigned = msg.clone();
        unsigned.writer = None;
        assert!(!run(&policy, &topic, &unsigned));

        assert!(!run(&policy, "prog/elsewhere", &msg));
    }

    #[test]
    fn service_topics_pass_and_junk_is_rejected_once_services_are_known() {
        let handlers = ServiceTopicHandlers::default();
        let policy = sector_gossip_policy(handlers.clone(), None);
        let sender = ZodeId::from_bytes([0; 32]);
        assert!(policy("svc", &sender, b"junk"));
        handlers.set(vec![Arc::new(Handler("svc"))]);
        assert!(policy("svc", &sender, b"junk"));
        assert!(!policy("prog/other", &sender, b"junk"));
    }
}
