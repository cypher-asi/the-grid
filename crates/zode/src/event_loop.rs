//! The Zode's network event loop.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use grid_core::{SectorRequest, SectorResponse};
use grid_net::{format_zode_id, NetworkEvent, NetworkService, OutboundRequestId, ZodeId};
use grid_service::{ServiceRegistry, TopicCommand};
use grid_storage::SectorStore;
use tokio::sync::{broadcast, mpsc, oneshot, Mutex};
use tracing::{debug, error, info, warn};

use crate::metrics::ZodeMetrics;
use crate::offload::{Offload, SectorReply};
use crate::peers::Peers;
use crate::types::LogEvent;

/// A sector request submitted by [`crate::Zode::sector_request`].
pub(crate) type SectorRequestSubmission = (
    ZodeId,
    SectorRequest,
    oneshot::Sender<Result<SectorResponse, String>>,
);

/// State shared between the event loop and the [`crate::Zode`] handle.
pub(crate) struct Shared {
    pub metrics: Arc<ZodeMetrics>,
    pub peers: Peers,
    pub topics: Arc<RwLock<Vec<String>>>,
    pub event_tx: broadcast::Sender<LogEvent>,
}

/// The loop's input channels.
pub(crate) struct Inputs {
    pub shutdown: mpsc::Receiver<()>,
    pub publish: mpsc::Receiver<(String, Vec<u8>)>,
    pub topic: mpsc::Receiver<TopicCommand>,
    pub direct: mpsc::Receiver<(String, String, Vec<u8>)>,
    pub sector_request: mpsc::Receiver<SectorRequestSubmission>,
}

pub(crate) struct EventLoop<S> {
    pub offload: Offload<S>,
    pub replies: mpsc::Receiver<SectorReply>,
    pub service_registry: Arc<tokio::sync::RwLock<ServiceRegistry>>,
    pub network: Arc<Mutex<NetworkService>>,
    pub shared: Shared,
    pub inputs: Inputs,
}

fn apply_topic_command(net: &mut NetworkService, topics: &RwLock<Vec<String>>, cmd: TopicCommand) {
    match cmd {
        TopicCommand::Subscribe(topic) => match net.subscribe(&topic) {
            Err(e) => warn!(error = %e, %topic, "dynamic subscribe failed"),
            Ok(()) => {
                info!(%topic, "dynamic subscribe");
                if let Ok(mut t) = topics.write() {
                    if !t.contains(&topic) {
                        t.push(topic);
                    }
                }
            }
        },
        TopicCommand::Unsubscribe(topic) => match net.unsubscribe(&topic) {
            Err(e) => warn!(error = %e, %topic, "dynamic unsubscribe failed"),
            Ok(()) => {
                info!(%topic, "dynamic unsubscribe");
                if let Ok(mut t) = topics.write() {
                    t.retain(|s| s != &topic);
                }
            }
        },
    }
}

fn publish(net: &mut NetworkService, topic: &str, data: Vec<u8>) {
    if let Err(e) = net.publish(topic, data) {
        warn!(error = %e, "gossip publish failed");
    }
}

impl<S: SectorStore + Send + Sync + 'static> EventLoop<S> {
    pub(crate) async fn run(mut self) {
        let mut pending: HashMap<
            OutboundRequestId,
            oneshot::Sender<Result<SectorResponse, String>>,
        > = HashMap::new();

        // Drain topic commands enqueued during service startup (e.g. Zephyr
        // zone subscriptions) so they are processed before the first publish.
        {
            let mut net = self.network.lock().await;
            while let Ok(cmd) = self.inputs.topic.try_recv() {
                apply_topic_command(&mut net, &self.shared.topics, cmd);
            }
        }

        let mut snapshot = tokio::time::interval(Duration::from_secs(2));
        snapshot.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            let event = {
                let mut net = self.network.lock().await;

                // Flush outbound consensus messages before polling for new
                // network events, so proposals and votes are not delayed
                // behind incoming gossip.
                while let Ok((t, d)) = self.inputs.publish.try_recv() {
                    publish(&mut net, &t, d);
                }

                tokio::select! {
                    biased;

                    _ = self.inputs.shutdown.recv() => {
                        info!("event loop shutting down");
                        return;
                    }
                    Some((topic, data)) = self.inputs.publish.recv() => {
                        publish(&mut net, &topic, data);
                        while let Ok((t, d)) = self.inputs.publish.try_recv() {
                            publish(&mut net, &t, d);
                        }
                        continue;
                    }
                    Some((channel, response)) = self.replies.recv() => {
                        if let Err(e) = net.send_sector_response(channel, response) {
                            error!(error = %e, "failed to send sector response");
                        }
                        continue;
                    }
                    _ = snapshot.tick() => {
                        let activity = net.peer_last_activity_millis();
                        self.shared.peers.refresh(|peer, info| {
                            if let Some(addr) = net.peer_remote_addr(peer) {
                                info.ip = Some(addr.ip().to_string());
                            }
                            info.last_activity_ms = activity.get(peer).copied();
                        });
                        continue;
                    }
                    event = net.next_event() => event,
                    Some((peer, request, response_tx)) = self.inputs.sector_request.recv() => {
                        let request_id = net.send_sector_request(&peer, request);
                        pending.insert(request_id, response_tx);
                        continue;
                    }
                    Some(cmd) = self.inputs.topic.recv() => {
                        apply_topic_command(&mut net, &self.shared.topics, cmd);
                        continue;
                    }
                    Some((target, topic, payload)) = self.inputs.direct.recv() => {
                        match grid_net::parse_zode_id(&target) {
                            Ok(peer) => {
                                let msg = grid_core::DirectMessage { topic, payload };
                                net.send_direct(&peer, msg);
                            }
                            Err(e) => {
                                warn!(error = %e, %target, "invalid peer id for direct message");
                            }
                        }
                        continue;
                    }
                }
            };

            let Some(event) = event else {
                warn!("network event stream ended");
                return;
            };

            match event {
                NetworkEvent::SectorRequestResult {
                    request_id,
                    response,
                    ..
                } => {
                    if let Some(tx) = pending.remove(&request_id) {
                        let _ = tx.send(Ok(*response));
                    }
                }
                NetworkEvent::SectorOutboundFailure {
                    request_id, error, ..
                } => {
                    if let Some(tx) = pending.remove(&request_id) {
                        let _ = tx.send(Err(error));
                    }
                }
                other => self.dispatch(other).await,
            }
        }
    }

    async fn dispatch(&self, event: NetworkEvent) {
        let event_tx = &self.shared.event_tx;
        match event {
            NetworkEvent::PeerConnected { peer, addr } => {
                let count = self.shared.peers.connected(peer, addr);
                self.shared.metrics.set_peer_count(count as u64);
                debug!(%peer, %addr, "peer connected");
                let _ = event_tx.send(LogEvent::PeerConnected(format_zode_id(&peer)));
            }
            NetworkEvent::PeerDisconnected { peer } => {
                let count = self.shared.peers.disconnected(&peer);
                self.shared.metrics.set_peer_count(count as u64);
                debug!(%peer, "peer disconnected");
                let _ = event_tx.send(LogEvent::PeerDisconnected(format_zode_id(&peer)));
            }
            NetworkEvent::IncomingSectorRequest {
                peer,
                request,
                channel,
            } => {
                if let Some((channel, busy)) = self.offload.sector_request(peer, request, channel) {
                    let mut net = self.network.lock().await;
                    if let Err(e) = net.send_sector_response(channel, busy) {
                        warn!(error = %e, "failed to send busy response");
                    }
                }
            }
            NetworkEvent::ListenAddress(addr) => {
                info!(%addr, "listening");
                let _ = event_tx.send(LogEvent::Started {
                    listen_addr: addr.to_string(),
                });
            }
            NetworkEvent::GossipMessage {
                topic,
                data,
                sender,
            } => {
                let registry = self.service_registry.read().await;
                crate::gossip::handle_gossip_message(&self.offload, &registry, topic, data, sender)
                    .await;
            }
            NetworkEvent::RelayReserved { addr } => {
                let _ = event_tx.send(LogEvent::RelayReady {
                    circuit_addr: addr.to_string(),
                });
            }
            NetworkEvent::RelayFailed { relay, error } => {
                let _ = event_tx.send(LogEvent::RelayFailed {
                    circuit_addr: relay.to_string(),
                    error,
                });
            }
            NetworkEvent::ConnectionFailed { peer, addr, error } => {
                let _ = event_tx.send(LogEvent::ConnectionFailed {
                    peer: format_zode_id(&peer),
                    error: format!("{addr}: {error}"),
                });
            }
            NetworkEvent::IncomingDirectMessage {
                peer,
                message,
                channel,
            } => {
                {
                    let registry = self.service_registry.read().await;
                    if let Some(handler) = registry.gossip_handler_for(&message.topic) {
                        handler
                            .on_gossip(
                                &message.topic,
                                &message.payload,
                                Some(format_zode_id(&peer)),
                            )
                            .await;
                    }
                }
                let mut net = self.network.lock().await;
                if let Err(e) =
                    net.send_direct_ack(channel, grid_core::DirectMessageAck { ok: true })
                {
                    warn!(error = %e, "failed to send direct message ack");
                }
            }
            NetworkEvent::SectorRequestResult { .. }
            | NetworkEvent::SectorOutboundFailure { .. }
            | NetworkEvent::DirectMessageResult { .. }
            | NetworkEvent::DirectMessageFailure { .. } => {}
        }
    }
}
