use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};

use axum::response::IntoResponse;
use axum::Router;
use grid_core::ProgramId;
use grid_rpc::SectorDispatch;
use tokio::sync::{broadcast, mpsc};
use tokio_util::sync::CancellationToken;
use tracing::{error, info};

use crate::context::{ServiceContext, ServiceEvent, TopicCommand};
use crate::descriptor::ServiceId;
use crate::error::ServiceError;
use crate::gossip::ServiceGossipHandler;
use crate::identity::NodeIdentity;
use crate::service::Service;

/// Manages the lifecycle of all active services on a Zode.
///
/// Tracks per-service running state via `active_services`. The merged
/// axum router is built once (after `start_all`) and stays static;
/// a per-service middleware layer gates requests at runtime, returning
/// 503 for stopped services.
pub struct ServiceRegistry {
    services: HashMap<ServiceId, Arc<dyn Service>>,
    contexts: HashMap<ServiceId, ServiceContext>,
    active_services: Arc<RwLock<HashSet<ServiceId>>>,
    sector_dispatch: Option<Arc<dyn SectorDispatch>>,
    ephemeral_key: [u8; 32],
    event_tx: broadcast::Sender<ServiceEvent>,
    shutdown: CancellationToken,
    gossip_handlers: Vec<Arc<dyn ServiceGossipHandler>>,
    publish_tx: Option<mpsc::Sender<(String, Vec<u8>)>>,
    topic_tx: Option<mpsc::Sender<TopicCommand>>,
    direct_tx: Option<mpsc::Sender<(String, String, Vec<u8>)>>,
    identity: Option<Arc<NodeIdentity>>,
    proof_registry: Option<Arc<grid_proof::ProofVerifierRegistry>>,
}

impl Default for ServiceRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ServiceRegistry {
    pub fn new() -> Self {
        let (event_tx, _) = broadcast::channel(256);
        Self {
            services: HashMap::new(),
            contexts: HashMap::new(),
            active_services: Arc::new(RwLock::new(HashSet::new())),
            sector_dispatch: None,
            ephemeral_key: [0u8; 32],
            event_tx,
            shutdown: CancellationToken::new(),
            gossip_handlers: Vec::new(),
            publish_tx: None,
            topic_tx: None,
            direct_tx: None,
            identity: None,
            proof_registry: None,
        }
    }

    /// Set the GossipSub publish and topic management channels.
    ///
    /// Must be called before `start_all` so that each `ServiceContext`
    /// receives a clone of these senders.
    pub fn set_channels(
        &mut self,
        publish_tx: mpsc::Sender<(String, Vec<u8>)>,
        topic_tx: mpsc::Sender<TopicCommand>,
        direct_tx: mpsc::Sender<(String, String, Vec<u8>)>,
    ) {
        self.publish_tx = Some(publish_tx);
        self.topic_tx = Some(topic_tx);
        self.direct_tx = Some(direct_tx);
    }

    /// Set the node identity that will be shared with all service contexts.
    pub fn set_identity(&mut self, identity: Arc<NodeIdentity>) {
        self.identity = Some(identity);
    }

    /// Set the proof verifier registry shared with all service contexts.
    pub fn set_proof_registry(&mut self, registry: Arc<grid_proof::ProofVerifierRegistry>) {
        self.proof_registry = Some(registry);
    }

    /// Register a service. Does NOT start it yet.
    pub fn register(&mut self, service: Arc<dyn Service>) -> Result<(), ServiceError> {
        let id = service
            .descriptor()
            .service_id()
            .map_err(|e| ServiceError::Descriptor(e.to_string()))?;

        if self.services.contains_key(&id) {
            return Err(ServiceError::AlreadyRegistered(
                service.descriptor().name.clone(),
            ));
        }

        info!(
            name = %service.descriptor().name,
            version = %service.descriptor().version,
            service_id = %id,
            "service registered"
        );
        self.services.insert(id, service);
        Ok(())
    }

    /// Start all registered services. Creates a [`ServiceContext`] for each and
    /// calls `on_start()`. Retains the `sector_dispatch` and `ephemeral_key`
    /// so that individual services can be restarted later via [`start_service`].
    pub async fn start_all(
        &mut self,
        sector_dispatch: Arc<dyn SectorDispatch>,
    ) -> Result<(), ServiceError> {
        let ephemeral_key = generate_ephemeral_key();
        self.sector_dispatch = Some(Arc::clone(&sector_dispatch));
        self.ephemeral_key = ephemeral_key;

        for (&id, service) in &self.services {
            let mut ctx = ServiceContext::new(
                id,
                Arc::clone(&sector_dispatch),
                ephemeral_key,
                self.event_tx.clone(),
                self.shutdown.child_token(),
            );
            if let (Some(ptx), Some(ttx)) = (&self.publish_tx, &self.topic_tx) {
                ctx.set_channels(ptx.clone(), ttx.clone());
            }
            if let Some(dtx) = &self.direct_tx {
                ctx.set_direct_channel(dtx.clone());
            }
            if let Some(ident) = &self.identity {
                ctx.set_identity(Arc::clone(ident));
            }
            if let Some(pr) = &self.proof_registry {
                ctx.set_proof_registry(Arc::clone(pr));
            }

            if let Err(e) = service.on_start(&ctx).await {
                error!(
                    name = %service.descriptor().name,
                    error = %e,
                    "service failed to start"
                );
                return Err(e);
            }

            if let Some(handler) = service.gossip_handler() {
                self.gossip_handlers.push(handler);
            }

            if let Ok(mut active) = self.active_services.write() {
                active.insert(id);
            }

            let _ = self.event_tx.send(ServiceEvent::Started { service_id: id });
            info!(
                name = %service.descriptor().name,
                "service started"
            );
            self.contexts.insert(id, ctx);
        }
        Ok(())
    }

    /// Stop all running services gracefully.
    pub async fn stop_all(&mut self) -> Result<(), ServiceError> {
        self.shutdown.cancel();

        for (&id, service) in &self.services {
            if let Err(e) = service.on_stop().await {
                error!(
                    name = %service.descriptor().name,
                    error = %e,
                    "service failed to stop cleanly"
                );
            }
            let _ = self.event_tx.send(ServiceEvent::Stopped { service_id: id });
            info!(name = %service.descriptor().name, "service stopped");
        }
        self.contexts.clear();
        if let Ok(mut active) = self.active_services.write() {
            active.clear();
        }
        Ok(())
    }

    /// Stop a single service by ID.
    ///
    /// Cancels the service's shutdown token, calls `on_stop()`, removes
    /// it from the active set, and emits [`ServiceEvent::Stopped`].
    /// No-op if the service is already stopped.
    pub async fn stop_service(&mut self, id: &ServiceId) -> Result<(), ServiceError> {
        let service = self
            .services
            .get(id)
            .ok_or_else(|| ServiceError::NotFound(id.to_hex()))?;

        let Some(ctx) = self.contexts.remove(id) else {
            return Ok(());
        };
        ctx.shutdown.cancel();

        if let Err(e) = service.on_stop().await {
            error!(service_id = %id, error = %e, "service failed to stop cleanly");
        }

        if let Ok(mut active) = self.active_services.write() {
            active.remove(id);
        }

        let _ = self
            .event_tx
            .send(ServiceEvent::Stopped { service_id: *id });
        info!(service_id = %id, "service stopped");
        Ok(())
    }

    /// Start a single previously-stopped service.
    ///
    /// Requires [`start_all`](Self::start_all) to have been called first
    /// (to initialize the shared sector dispatch). Creates a fresh
    /// [`ServiceContext`], calls `on_start()`, and adds the service to
    /// the active set. No-op if already running.
    pub async fn start_service(&mut self, id: &ServiceId) -> Result<(), ServiceError> {
        if self.contexts.contains_key(id) {
            return Ok(());
        }

        let sector_dispatch = self.sector_dispatch.as_ref().ok_or_else(|| {
            ServiceError::NotInitialized("start_all must be called before start_service".into())
        })?;

        let service = self
            .services
            .get(id)
            .ok_or_else(|| ServiceError::NotFound(id.to_hex()))?;

        let mut ctx = ServiceContext::new(
            *id,
            Arc::clone(sector_dispatch),
            self.ephemeral_key,
            self.event_tx.clone(),
            self.shutdown.child_token(),
        );
        if let (Some(ptx), Some(ttx)) = (&self.publish_tx, &self.topic_tx) {
            ctx.set_channels(ptx.clone(), ttx.clone());
        }
        if let Some(dtx) = &self.direct_tx {
            ctx.set_direct_channel(dtx.clone());
        }
        if let Some(ident) = &self.identity {
            ctx.set_identity(Arc::clone(ident));
        }
        if let Some(pr) = &self.proof_registry {
            ctx.set_proof_registry(Arc::clone(pr));
        }

        service.on_start(&ctx).await?;

        if let Ok(mut active) = self.active_services.write() {
            active.insert(*id);
        }

        let _ = self
            .event_tx
            .send(ServiceEvent::Started { service_id: *id });
        info!(service_id = %id, "service started");
        self.contexts.insert(*id, ctx);
        Ok(())
    }

    /// Shared handle to the set of currently-active service IDs.
    ///
    /// Used by the per-service router middleware to gate requests at
    /// runtime without rebuilding the router.
    pub fn active_services(&self) -> Arc<RwLock<HashSet<ServiceId>>> {
        Arc::clone(&self.active_services)
    }

    /// Build a merged axum `Router` with all service routes mounted at
    /// `/services/{service_id_hex}/`.
    ///
    /// Each sub-router is wrapped with a middleware that returns
    /// `503 Service Unavailable` when the service is not in the
    /// active set, allowing per-service stop/start without rebuilding
    /// the router.
    pub fn merged_router(&self) -> Router {
        let mut app = Router::new();
        for (&id, service) in &self.services {
            if let Some(ctx) = self.contexts.get(&id) {
                let prefix = format!("/services/{}", id.to_hex());
                let gate_state = (id, Arc::clone(&self.active_services));
                let service_router =
                    service
                        .routes(ctx)
                        .layer(axum::middleware::from_fn_with_state(
                            gate_state,
                            active_service_gate,
                        ));
                app = app.nest(&prefix, service_router);
            }
        }
        app
    }

    /// List all registered service descriptors, sorted by name.
    pub fn list_services(&self) -> Vec<ServiceInfo> {
        let mut list: Vec<ServiceInfo> = self
            .services
            .iter()
            .map(|(&id, svc)| {
                let running = self.contexts.contains_key(&id);
                ServiceInfo {
                    id,
                    descriptor: svc.descriptor().clone(),
                    running,
                    routes: svc.route_info(),
                    config_schema: svc.config_schema(),
                    config: svc.current_config(),
                }
            })
            .collect();
        list.sort_by(|a, b| a.descriptor.name.cmp(&b.descriptor.name));
        list
    }

    /// Collect the union of all registered services' required + owned programs.
    pub fn required_programs(&self) -> HashSet<ProgramId> {
        let mut programs = HashSet::new();
        for service in self.services.values() {
            programs.extend(service.descriptor().all_program_ids());
        }
        programs
    }

    /// Collect the union of programs needed by currently **running** services.
    pub fn active_programs(&self) -> HashSet<ProgramId> {
        let mut programs = HashSet::new();
        for (&id, service) in &self.services {
            if self.contexts.contains_key(&id) {
                programs.extend(service.descriptor().all_program_ids());
            }
        }
        programs
    }

    /// Collect live metrics from all running services.
    pub fn service_metrics(&self) -> HashMap<String, serde_json::Value> {
        self.services
            .iter()
            .filter(|(id, _)| self.contexts.contains_key(id))
            .map(|(_, svc)| (svc.descriptor().name.clone(), svc.metrics()))
            .collect()
    }

    pub fn event_tx(&self) -> &broadcast::Sender<ServiceEvent> {
        &self.event_tx
    }

    /// Register a gossip handler that can intercept GossipSub messages
    /// on topics it claims via [`ServiceGossipHandler::handles_topic`].
    pub fn register_gossip_handler(&mut self, handler: Arc<dyn ServiceGossipHandler>) {
        self.gossip_handlers.push(handler);
    }

    /// Every registered gossip handler (for checks that run outside the
    /// registry lock, such as a network gossip policy).
    pub fn gossip_handlers(&self) -> Vec<Arc<dyn ServiceGossipHandler>> {
        self.gossip_handlers.clone()
    }

    /// Find the first handler that claims this topic, if any.
    pub fn gossip_handler_for(&self, topic: &str) -> Option<&Arc<dyn ServiceGossipHandler>> {
        self.gossip_handlers.iter().find(|h| h.handles_topic(topic))
    }
}

/// Snapshot info about a registered service.
#[derive(Debug, Clone)]
pub struct ServiceInfo {
    pub id: ServiceId,
    pub descriptor: crate::descriptor::ServiceDescriptor,
    pub running: bool,
    pub routes: Vec<crate::service::RouteInfo>,
    /// Declared configuration fields (empty for services with no settings).
    pub config_schema: Vec<crate::config::ConfigField>,
    /// Current live configuration values as a flat JSON object.
    pub config: serde_json::Value,
}

/// Per-service middleware: returns 503 when the service is not in the active set.
async fn active_service_gate(
    axum::extract::State((service_id, active_set)): axum::extract::State<(
        ServiceId,
        Arc<RwLock<HashSet<ServiceId>>>,
    )>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let is_active = active_set
        .read()
        .map(|set| set.contains(&service_id))
        .unwrap_or(false);
    if is_active {
        next.run(request).await
    } else {
        axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response()
    }
}

/// Generates the per-process HMAC key that authenticates service tokens.
///
/// Anyone who can guess this key can forge service tokens, so it must be
/// unpredictable: it is drawn from the OS RNG, never derived from
/// guessable inputs such as the clock or the process id.
fn generate_ephemeral_key() -> [u8; 32] {
    use rand_core::{OsRng, RngCore};
    let mut key = [0u8; 32];
    OsRng.fill_bytes(&mut key);
    key
}

#[cfg(test)]
mod tests;
