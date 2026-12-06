use super::*;
use async_trait::async_trait;
use grid_core::{SectorRequest, SectorResponse};
use std::sync::atomic::{AtomicUsize, Ordering};

#[test]
fn generated_ephemeral_keys_differ() {
    assert_ne!(generate_ephemeral_key(), generate_ephemeral_key());
}

#[test]
fn generated_ephemeral_key_is_not_all_zeros() {
    assert_ne!(generate_ephemeral_key(), [0u8; 32]);
}

struct StubDispatch;
impl SectorDispatch for StubDispatch {
    fn dispatch(&self, _req: &SectorRequest) -> SectorResponse {
        unimplemented!("stub")
    }
}

struct StubService {
    descriptor: crate::descriptor::ServiceDescriptor,
}

impl StubService {
    fn new(name: &str) -> Self {
        Self {
            descriptor: crate::descriptor::ServiceDescriptor {
                name: name.into(),
                version: "1.0.0".into(),
                required_programs: vec![],
                owned_programs: vec![],
                summary: String::new(),
            },
        }
    }
}

#[async_trait]
impl Service for StubService {
    fn descriptor(&self) -> &crate::descriptor::ServiceDescriptor {
        &self.descriptor
    }
    fn routes(&self, _ctx: &ServiceContext) -> Router {
        Router::new()
    }
    async fn on_start(&self, _ctx: &ServiceContext) -> Result<(), ServiceError> {
        Ok(())
    }
    async fn on_stop(&self) -> Result<(), ServiceError> {
        Ok(())
    }
}

fn make_registry_with_service(name: &str) -> (ServiceRegistry, ServiceId) {
    let mut reg = ServiceRegistry::new();
    let svc = Arc::new(StubService::new(name));
    let id = svc.descriptor.service_id().unwrap();
    reg.register(svc).unwrap();
    (reg, id)
}

#[tokio::test]
async fn start_all_populates_active_set() {
    let (mut reg, id) = make_registry_with_service("alpha");
    let dispatch: Arc<dyn SectorDispatch> = Arc::new(StubDispatch);
    reg.start_all(dispatch).await.unwrap();

    let active = reg.active_services();
    assert!(active.read().unwrap().contains(&id));
    assert!(reg.contexts.contains_key(&id));
}

#[tokio::test]
async fn stop_service_removes_from_active_set() {
    let (mut reg, id) = make_registry_with_service("bravo");
    reg.start_all(Arc::new(StubDispatch)).await.unwrap();

    reg.stop_service(&id).await.unwrap();

    assert!(!reg.active_services().read().unwrap().contains(&id));
    assert!(!reg.contexts.contains_key(&id));
}

#[tokio::test]
async fn start_service_re_adds_to_active_set() {
    let (mut reg, id) = make_registry_with_service("charlie");
    reg.start_all(Arc::new(StubDispatch)).await.unwrap();

    reg.stop_service(&id).await.unwrap();
    reg.start_service(&id).await.unwrap();

    assert!(reg.active_services().read().unwrap().contains(&id));
    assert!(reg.contexts.contains_key(&id));
}

#[tokio::test]
async fn start_service_before_start_all_returns_not_initialized() {
    let (mut reg, id) = make_registry_with_service("delta");
    let err = reg.start_service(&id).await.unwrap_err();
    assert!(
        matches!(err, ServiceError::NotInitialized(_)),
        "expected NotInitialized, got {err:?}"
    );
}

#[tokio::test]
async fn stop_service_unknown_id_returns_not_found() {
    let mut reg = ServiceRegistry::new();
    let fake_id = ServiceId::from([0xAA; 32]);
    let err = reg.stop_service(&fake_id).await.unwrap_err();
    assert!(
        matches!(err, ServiceError::NotFound(_)),
        "expected NotFound, got {err:?}"
    );
}

#[tokio::test]
async fn stop_service_is_idempotent() {
    let (mut reg, id) = make_registry_with_service("echo");
    reg.start_all(Arc::new(StubDispatch)).await.unwrap();

    reg.stop_service(&id).await.unwrap();
    reg.stop_service(&id).await.unwrap();
}

#[tokio::test]
async fn start_service_is_idempotent() {
    let (mut reg, id) = make_registry_with_service("foxtrot");
    reg.start_all(Arc::new(StubDispatch)).await.unwrap();

    reg.start_service(&id).await.unwrap();
    assert!(reg.active_services().read().unwrap().contains(&id));
}

#[tokio::test]
async fn stop_all_clears_active_set() {
    let (mut reg, id) = make_registry_with_service("golf");
    reg.start_all(Arc::new(StubDispatch)).await.unwrap();

    reg.stop_all().await.unwrap();

    assert!(!reg.active_services().read().unwrap().contains(&id));
    assert!(reg.contexts.is_empty());
}

struct CountingGossipHandler {
    topic_prefix: String,
    call_count: Arc<AtomicUsize>,
}

#[async_trait]
impl ServiceGossipHandler for CountingGossipHandler {
    fn handles_topic(&self, topic: &str) -> bool {
        topic.starts_with(&self.topic_prefix)
    }

    async fn on_gossip(&self, _topic: &str, _data: &[u8], _sender: Option<String>) {
        self.call_count.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn gossip_handler_for_returns_matching_handler() {
    let mut reg = ServiceRegistry::new();
    let counter = Arc::new(AtomicUsize::new(0));
    reg.register_gossip_handler(Arc::new(CountingGossipHandler {
        topic_prefix: "consensus/".into(),
        call_count: Arc::clone(&counter),
    }));

    assert!(reg.gossip_handler_for("consensus/epoch-1").is_some());
}

#[test]
fn gossip_handler_for_returns_none_on_unhandled_topic() {
    let mut reg = ServiceRegistry::new();
    reg.register_gossip_handler(Arc::new(CountingGossipHandler {
        topic_prefix: "consensus/".into(),
        call_count: Arc::new(AtomicUsize::new(0)),
    }));

    assert!(reg.gossip_handler_for("prog/abc123").is_none());
}

#[tokio::test]
async fn gossip_handler_receives_messages() {
    let mut reg = ServiceRegistry::new();
    let counter = Arc::new(AtomicUsize::new(0));
    reg.register_gossip_handler(Arc::new(CountingGossipHandler {
        topic_prefix: "my-svc/".into(),
        call_count: Arc::clone(&counter),
    }));

    let handler = reg.gossip_handler_for("my-svc/topic").unwrap();
    handler
        .on_gossip("my-svc/topic", b"payload", Some("peer1".into()))
        .await;

    assert_eq!(counter.load(Ordering::SeqCst), 1);
}
