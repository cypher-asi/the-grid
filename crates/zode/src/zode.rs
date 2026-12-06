use std::collections::HashSet;
use std::sync::{Arc, RwLock};

use grid_core::{ProgramId, ProofSystem};
use grid_net::{format_zode_id, NetworkService, NodeKey, ZodeId};
use grid_proof::ProofVerifierRegistry;
use grid_proof_stark::StarkShapeVerifier;
use grid_service::ServiceRegistry;
use grid_storage::{RocksStorage, SectorStore};
use tokio::sync::{broadcast, mpsc, Mutex};
use tracing::{info, warn};

use grid_rpc::{NodeStatus, RpcConfig, RpcServer};

use crate::config::ZodeConfig;
use crate::error::ZodeError;
use crate::event_loop::{EventLoop, Inputs, SectorRequestSubmission, Shared};
use crate::gossip_policy::ServiceTopicHandlers;
use crate::local_writer::LocalSectorDispatch;
use crate::metrics::ZodeMetrics;
use crate::offload::Offload;
use crate::peers::Peers;
use crate::rpc_token::{write_rpc_token, RPC_TOKEN_FILE};
use crate::sector_handler::{RpcSectorDispatch, SectorRequestHandler};
use crate::startup::{self, NodeStatusProvider};
pub use crate::types::{LogEvent, ZodeStatus};

/// The Zode — ties together storage, network, proof, and programs.
///
/// Created via [`Zode::start`]. The event loop runs in a background tokio
/// task; the caller interacts via [`status`](Zode::status),
/// [`subscribe_events`](Zode::subscribe_events), and
/// [`shutdown`](Zode::shutdown).
pub struct Zode {
    metrics: Arc<ZodeMetrics>,
    storage: Arc<RocksStorage>,
    network: Arc<Mutex<NetworkService>>,
    zode_id: ZodeId,
    node_key: NodeKey,
    data_dir: std::path::PathBuf,
    topics: Arc<RwLock<Vec<String>>>,
    peers: Peers,
    event_tx: broadcast::Sender<LogEvent>,
    shutdown_tx: mpsc::Sender<()>,
    publish_tx: mpsc::Sender<(String, Vec<u8>)>,
    sector_request_tx: mpsc::Sender<SectorRequestSubmission>,
    event_loop_handle: Mutex<Option<tokio::task::JoinHandle<()>>>,
    rpc_server: Mutex<Option<RpcServer>>,
    rpc_config: RpcConfig,
    service_registry: Arc<tokio::sync::RwLock<ServiceRegistry>>,
    service_topics: ServiceTopicHandlers,
}

impl Zode {
    /// Start the Zode with the given configuration.
    ///
    /// Starts the network first to obtain the Zode id; without a configured
    /// key it derives a unique storage path from the last 6 characters of
    /// the id. Then it opens storage, starts the services and the RPC
    /// server, and begins the event loop.
    pub async fn start(mut config: ZodeConfig) -> Result<Self, ZodeError> {
        let has_key = config.network.key.is_some();
        let service_topics = ServiceTopicHandlers::default();
        let started = startup::start_network(&config, &service_topics).await?;
        let zode_id = started.zode_id;
        let node_key = started.network.node_key().clone();

        if !has_key {
            let zode_id_str = format_zode_id(&zode_id);
            let suffix = &zode_id_str[zode_id_str.len().saturating_sub(6)..];
            let base_name = config
                .storage
                .path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "data".to_string());
            let parent = config
                .storage
                .path
                .parent()
                .unwrap_or_else(|| std::path::Path::new("."));
            config.storage.path = parent.join(format!("{base_name}-{suffix}"));
        }
        let data_dir = config.storage.path.clone();

        let storage_config = config.storage.clone();
        let storage_result =
            tokio::task::spawn_blocking(move || RocksStorage::open(storage_config))
                .await
                .map_err(|e| ZodeError::Other(format!("blocking init task panicked: {e}")))?;
        let storage = Arc::new(storage_result.map_err(ZodeError::Storage)?);
        info!(path = ?config.storage.path, "storage opened");

        let (event_tx, _) = broadcast::channel(256);
        let (shutdown_tx, shutdown_rx) = mpsc::channel(1);
        let (publish_tx, publish_rx) = mpsc::channel(65_536);
        let (sector_request_tx, sector_request_rx) = mpsc::channel(16);
        let metrics = Arc::new(ZodeMetrics::default());
        let peers = Peers::default();

        // STARK shape proofs need no setup and no key files.
        let mut proof_registry = ProofVerifierRegistry::new();
        proof_registry.register(ProofSystem::Stark, Arc::new(StarkShapeVerifier::new()?));
        let proof_registry = Arc::new(proof_registry);

        let sector_handler = Arc::new(SectorRequestHandler::new(
            Arc::clone(&storage),
            started.effective,
            config.sector_limits.clone(),
            config.sector_filter.clone(),
            Arc::clone(&metrics),
            Arc::clone(&proof_registry),
            crate::config::default_program_rules(),
        ));

        let (topic_tx, topic_rx) = mpsc::channel(512);
        let (direct_tx, direct_rx) = mpsc::channel(64);

        let mut service_registry = ServiceRegistry::new();
        service_registry.set_channels(publish_tx.clone(), topic_tx, direct_tx);
        service_registry.set_identity(startup::node_identity(&node_key));
        service_registry.set_proof_registry(proof_registry);
        startup::register_default_services(&mut service_registry, &config.service_configs);
        let service_programs = service_registry.required_programs();
        if !service_programs.is_empty() {
            info!(
                count = service_programs.len(),
                "service-required programs added"
            );
        }

        let local_dispatch =
            LocalSectorDispatch::new(Arc::clone(&sector_handler), node_key.clone());
        if let Err(e) = service_registry.start_all(Arc::new(local_dispatch)).await {
            warn!(error = %e, "failed to start services");
        }
        service_topics.set(service_registry.gossip_handlers());

        let service_router = service_registry.merged_router();
        let topics = Arc::new(RwLock::new(started.topics));

        let node_status: Arc<dyn NodeStatus> = Arc::new(NodeStatusProvider {
            zode_id,
            metrics: Arc::clone(&metrics),
            storage: Arc::clone(&storage),
            peers: peers.clone(),
            topics: Arc::clone(&topics),
        });

        let rpc_server = Self::start_rpc(
            &config.rpc,
            &data_dir,
            &event_tx,
            Arc::new(RpcSectorDispatch(Arc::clone(&sector_handler))),
            node_status,
            service_router,
        )
        .await;

        let network = Arc::new(Mutex::new(started.network));
        let service_registry = Arc::new(tokio::sync::RwLock::new(service_registry));
        let (offload, replies) =
            Offload::new(sector_handler, Arc::clone(&metrics), event_tx.clone());
        let event_loop = EventLoop {
            offload,
            replies,
            service_registry: Arc::clone(&service_registry),
            network: Arc::clone(&network),
            shared: Shared {
                metrics: Arc::clone(&metrics),
                peers: peers.clone(),
                topics: Arc::clone(&topics),
                event_tx: event_tx.clone(),
            },
            inputs: Inputs {
                shutdown: shutdown_rx,
                publish: publish_rx,
                topic: topic_rx,
                direct: direct_rx,
                sector_request: sector_request_rx,
            },
        };
        let event_loop_handle = tokio::spawn(event_loop.run());

        Ok(Self {
            metrics,
            storage,
            network,
            zode_id,
            node_key,
            data_dir,
            topics,
            peers,
            event_tx,
            shutdown_tx,
            publish_tx,
            sector_request_tx,
            event_loop_handle: Mutex::new(Some(event_loop_handle)),
            rpc_server: Mutex::new(rpc_server),
            rpc_config: config.rpc.clone(),
            service_registry,
            service_topics,
        })
    }

    async fn start_rpc(
        config: &RpcConfig,
        data_dir: &std::path::Path,
        event_tx: &broadcast::Sender<LogEvent>,
        dispatch: Arc<dyn grid_rpc::SectorDispatch>,
        node_status: Arc<dyn NodeStatus>,
        service_router: axum::Router,
    ) -> Option<RpcServer> {
        if !config.enabled {
            return None;
        }
        match RpcServer::start(config, dispatch, Some(node_status), Some(service_router)).await {
            Ok(rpc) => {
                let token_path = data_dir.join(RPC_TOKEN_FILE);
                if let Err(e) = write_rpc_token(&token_path, rpc.api_key()).await {
                    warn!(error = %e, path = ?token_path, "failed to write RPC token file");
                }
                let _ = event_tx.send(LogEvent::RpcStarted {
                    bind_addr: rpc.bind_addr().to_string(),
                    token_path: token_path.display().to_string(),
                });
                Some(rpc)
            }
            Err(e) => {
                warn!(error = %e, "failed to start RPC server");
                None
            }
        }
    }

    /// Get a status snapshot of the running Zode (lock-free, never blocks).
    pub fn status(&self) -> ZodeStatus {
        if let Ok(rpc) = self.rpc_server.try_lock() {
            if let Some(ref rpc) = *rpc {
                self.metrics.set_rpc_requests(rpc.requests_total());
            }
        }
        let mut metrics = self.metrics.snapshot();
        if let Ok(stats) = self.storage.sector_stats() {
            metrics.sectors_stored_total = stats.entry_count;
            metrics.db_size_bytes = stats.sector_size_bytes;
        }
        let (rpc_enabled, rpc_addr, rpc_auth_required) = if let Ok(rpc) = self.rpc_server.try_lock()
        {
            match *rpc {
                Some(ref rpc) => (true, Some(rpc.bind_addr().to_string()), true),
                None => (false, None, false),
            }
        } else {
            (self.rpc_config.enabled, None, self.rpc_config.enabled)
        };
        let peers = self.peers.views();
        ZodeStatus {
            zode_id: format_zode_id(&self.zode_id),
            peer_count: peers.connected.len() as u64,
            connected_peers: peers.connected,
            topics: self.topics(),
            metrics,
            rpc_enabled,
            rpc_addr,
            rpc_auth_required,
            peer_ips: peers.ips,
            peer_last_activity: peers.last_activity,
        }
    }

    /// Subscribe to structured log events from the Zode.
    pub fn subscribe_events(&self) -> broadcast::Receiver<LogEvent> {
        self.event_tx.subscribe()
    }

    /// Access the metrics (for direct reads from atomic counters).
    pub fn metrics(&self) -> &Arc<ZodeMetrics> {
        &self.metrics
    }

    /// The node's ML-DSA-87 identity key (persist [`NodeKey::seed`] to
    /// keep the Zode id across restarts).
    pub fn node_key(&self) -> &NodeKey {
        &self.node_key
    }

    /// Every peer address observed during this session as `z2z://`
    /// strings, for persistence and later bootstrap dialing. Safe to call
    /// after [`shutdown`](Self::shutdown).
    pub async fn peer_addrs(&self) -> Vec<String> {
        self.network.lock().await.peer_addr_strings()
    }

    /// The actual data directory (unique per Zode id).
    pub fn data_dir(&self) -> &std::path::Path {
        &self.data_dir
    }

    /// Access the underlying storage (for advanced queries).
    pub fn storage(&self) -> &Arc<RocksStorage> {
        &self.storage
    }

    /// Snapshot of currently subscribed topic strings (e.g. `"prog/{hex}"`).
    pub fn topics(&self) -> Vec<String> {
        self.topics.read().map(|t| t.clone()).unwrap_or_default()
    }

    /// Queue a gossip publish. The event loop sends it on the next
    /// iteration (non-blocking from the caller's perspective).
    pub fn publish(&self, topic: String, data: Vec<u8>) {
        if let Err(e) = self.publish_tx.try_send((topic, data)) {
            warn!(error = %e, "publish channel full or closed");
        }
    }

    /// Send a sector protocol request to a specific peer and await the
    /// response. The request is routed through the event loop so the
    /// network lock is acquired safely.
    pub async fn sector_request(
        &self,
        peer_id: &str,
        request: grid_core::SectorRequest,
    ) -> Result<grid_core::SectorResponse, String> {
        let peer = grid_net::parse_zode_id(peer_id).map_err(|e| format!("invalid peer ID: {e}"))?;
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.sector_request_tx
            .send((peer, request, tx))
            .await
            .map_err(|_| "sector request channel closed".to_string())?;
        match tokio::time::timeout(std::time::Duration::from_secs(30), rx).await {
            Ok(Ok(resp)) => resp,
            Ok(Err(_)) => Err("sector response channel dropped".to_string()),
            Err(_) => Err("sector request timed out after 30s".to_string()),
        }
    }

    /// Access the network service (for advanced operations).
    pub fn network(&self) -> &Arc<Mutex<NetworkService>> {
        &self.network
    }

    /// Stop a single service and unsubscribe from any programs that are no
    /// longer required by any running service.
    pub async fn stop_service(&self, id: &grid_service::ServiceId) -> Result<(), ZodeError> {
        let mut registry = self.service_registry.write().await;
        registry
            .stop_service(id)
            .await
            .map_err(ZodeError::Service)?;
        self.service_topics.set(registry.gossip_handlers());
        let still_needed = registry.active_programs();
        drop(registry);

        self.sync_topics(&still_needed).await;
        Ok(())
    }

    /// Start a single previously-stopped service and subscribe to any new
    /// programs it requires.
    pub async fn start_service(&self, id: &grid_service::ServiceId) -> Result<(), ZodeError> {
        let mut registry = self.service_registry.write().await;
        registry
            .start_service(id)
            .await
            .map_err(ZodeError::Service)?;
        self.service_topics.set(registry.gossip_handlers());
        let needed = registry.active_programs();
        drop(registry);

        self.sync_topics(&needed).await;
        Ok(())
    }

    /// Reconcile topic subscriptions with the set of programs that running
    /// services actually need.
    async fn sync_topics(&self, needed_programs: &HashSet<ProgramId>) {
        let needed_topics: HashSet<String> = needed_programs
            .iter()
            .map(grid_core::program_topic)
            .collect();
        let current_topics: HashSet<String> = self.topics().into_iter().collect();

        let mut net = self.network.lock().await;
        for topic in current_topics.difference(&needed_topics) {
            if let Err(e) = net.unsubscribe(topic) {
                warn!(topic, error = %e, "failed to unsubscribe from topic");
            } else {
                info!(topic, "unsubscribed from topic");
            }
        }
        for topic in needed_topics.difference(&current_topics) {
            if let Err(e) = net.subscribe(topic) {
                warn!(topic, error = %e, "failed to subscribe to topic");
            } else {
                info!(topic, "subscribed to topic");
            }
        }
        drop(net);

        if let Ok(mut topics) = self.topics.write() {
            *topics = needed_topics.into_iter().collect();
        }
    }

    /// Access the service registry.
    pub fn service_registry(&self) -> &Arc<tokio::sync::RwLock<ServiceRegistry>> {
        &self.service_registry
    }

    /// Gracefully shut down the Zode and wait for the event loop to exit.
    pub async fn shutdown(&self) {
        let _ = self.event_tx.send(LogEvent::ShuttingDown);
        if let Err(e) = self.service_registry.write().await.stop_all().await {
            warn!(error = %e, "error stopping services");
        }
        if let Some(rpc) = self.rpc_server.lock().await.take() {
            rpc.shutdown().await;
        }
        let _ = self.shutdown_tx.send(()).await;
        if let Some(handle) = self.event_loop_handle.lock().await.take() {
            let _ = handle.await;
        }
        // Close the network so the listeners release their sockets before
        // the service is dropped and a restart can bind the same address.
        self.network.lock().await.close().await;
        info!("zode shutdown complete");
    }
}
