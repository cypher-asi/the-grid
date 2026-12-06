use grid_net::{format_zode_id, ZodeId};
use grid_service::ServiceRegistry;
use grid_storage::SectorStore;
use tracing::debug;

use crate::offload::Offload;

/// Route one verified gossip message.
///
/// The z2z gossip policy has already checked a sector append's writer
/// signature ([`crate::gossip_policy`]). Service topics go to the service's
/// handler; sector appends are handled off the event loop by `offload`
/// (or dropped when it is busy).
pub(crate) async fn handle_gossip_message<S: SectorStore + Send + Sync + 'static>(
    offload: &Offload<S>,
    service_registry: &ServiceRegistry,
    topic: String,
    data: Vec<u8>,
    sender: ZodeId,
) {
    let sender = format_zode_id(&sender);
    debug!(%topic, bytes = data.len(), %sender, "gossip message received");

    if let Some(handler) = service_registry.gossip_handler_for(&topic) {
        handler.on_gossip(&topic, &data, Some(sender)).await;
        return;
    }
    offload.gossip_append(topic, data, sender);
}
