//! Startup helpers for [`crate::Zode`]: the network, the node identity, the
//! default services and the RPC status provider.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};

use grid_core::ProgramId;
use grid_net::{format_zode_id, NetworkService, NodeKey, ZodeId};
use grid_rpc::NodeStatus;
use grid_service::{NodeIdentity, ServiceError, ServiceRegistry};
use grid_storage::{RocksStorage, SectorStore};
use serde_json::Value;
use tracing::{debug, info, warn};

use crate::config::ZodeConfig;
use crate::error::ZodeError;
use crate::gossip_policy::{sector_gossip_policy, ServiceTopicHandlers};
use crate::metrics::ZodeMetrics;
use crate::peers::Peers;
use crate::types::ZodeStatus;

/// A started network with its subscribed program topics.
pub(crate) struct StartedNetwork {
    pub network: NetworkService,
    pub zode_id: ZodeId,
    pub topics: Vec<String>,
    pub effective: HashSet<ProgramId>,
}

/// Start the network with the sector gossip policy installed and subscribe
/// to every effective program topic.
pub(crate) async fn start_network(
    config: &ZodeConfig,
    service_topics: &ServiceTopicHandlers,
) -> Result<StartedNetwork, ZodeError> {
    let mut net_config = config.network.clone();
    net_config.gossip_policy = Some(sector_gossip_policy(
        service_topics.clone(),
        net_config.gossip_policy.take(),
    ));
    let mut network = NetworkService::new(net_config)
        .await
        .map_err(ZodeError::Network)?;
    let zode_id = *network.local_zode_id();
    info!(zode_id = %format_zode_id(&zode_id), "network started");

    let effective = config.effective_topics();
    let mut topics = Vec::new();
    for pid in &effective {
        let topic = grid_core::program_topic(pid);
        network.subscribe(&topic).map_err(ZodeError::Network)?;
        topics.push(topic);
        debug!(program_id = %pid.to_hex(), "subscribed to topic");
    }
    Ok(StartedNetwork {
        network,
        zode_id,
        topics,
        effective,
    })
}

/// The services' view of the node identity, signing with `key`.
pub(crate) fn node_identity(key: &NodeKey) -> Arc<NodeIdentity> {
    let zode_id = key.node_id();
    let signer = key.clone();
    Arc::new(NodeIdentity::new(
        format_zode_id(&zode_id),
        *zode_id.as_bytes(),
        key.verifying_key(),
        Arc::new(move |data: &[u8]| {
            signer
                .sign(data)
                .map_err(|e| ServiceError::Other(e.to_string()))
        }),
    ))
}

/// Register the built-in services (Identity, Interlink, Zephyr).
pub(crate) fn register_default_services(
    registry: &mut ServiceRegistry,
    service_configs: &HashMap<String, Value>,
) {
    match grid_services_identity::IdentityService::new() {
        Ok(svc) => {
            if let Err(e) = registry.register(Arc::new(svc)) {
                warn!(error = %e, "failed to register identity service");
            }
        }
        Err(e) => warn!(error = %e, "failed to create identity service"),
    }

    match grid_services_interlink::InterlinkService::new() {
        Ok(svc) => {
            if let Err(e) = registry.register(Arc::new(svc)) {
                warn!(error = %e, "failed to register interlink service");
            }
        }
        Err(e) => warn!(error = %e, "failed to create interlink service"),
    }

    let zephyr_config = match service_configs.get("ZEPHYR") {
        Some(val) => {
            match serde_json::from_value::<grid_services_zephyr::ZephyrConfig>(val.clone()) {
                Ok(cfg) => cfg,
                Err(e) => {
                    warn!(error = %e, "invalid ZEPHYR config, using defaults");
                    grid_services_zephyr::ZephyrConfig::default()
                }
            }
        }
        None => grid_services_zephyr::ZephyrConfig::default(),
    };

    match grid_services_zephyr::ZephyrService::new(zephyr_config) {
        Ok(svc) => {
            if let Err(e) = registry.register(Arc::new(svc)) {
                warn!(error = %e, "failed to register zephyr service");
            }
        }
        Err(e) => warn!(error = %e, "failed to create zephyr service"),
    }
}

/// Serves `node.status` over RPC from the shared state, without a
/// reference to the [`crate::Zode`].
pub(crate) struct NodeStatusProvider {
    pub zode_id: ZodeId,
    pub metrics: Arc<ZodeMetrics>,
    pub storage: Arc<RocksStorage>,
    pub peers: Peers,
    pub topics: Arc<RwLock<Vec<String>>>,
}

impl NodeStatus for NodeStatusProvider {
    fn status(&self) -> Value {
        let mut metrics = self.metrics.snapshot();
        if let Ok(stats) = self.storage.sector_stats() {
            metrics.sectors_stored_total = stats.entry_count;
            metrics.db_size_bytes = stats.sector_size_bytes;
        }
        let peers = self.peers.views();
        let status = ZodeStatus {
            zode_id: format_zode_id(&self.zode_id),
            peer_count: peers.connected.len() as u64,
            connected_peers: peers.connected,
            topics: self.topics.read().map(|t| t.clone()).unwrap_or_default(),
            metrics,
            rpc_enabled: true,
            rpc_addr: None,
            rpc_auth_required: true,
            peer_ips: peers.ips,
            peer_last_activity: peers.last_activity,
        };
        serde_json::to_value(status).unwrap_or_default()
    }
}
