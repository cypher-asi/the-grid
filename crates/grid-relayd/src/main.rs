#![forbid(unsafe_code)]

mod addr;
mod config;
mod identity;

use std::collections::HashSet;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Parser;
use futures::StreamExt;
use libp2p::swarm::{NetworkBehaviour, SwarmEvent};
use libp2p::{identify, kad, ping, relay, Multiaddr, PeerId, StreamProtocol};
use tracing::{debug, info, warn};

use crate::addr::{
    is_globally_routable, is_peer_circuit_addr_via_relay, normalize_multiaddr, strip_p2p_suffix,
};
use crate::config::{current_env, parse_config, Cli};
use crate::identity::load_or_generate_keypair;

const GRID_KAD_PROTOCOL: &str = "/grid/kad/1.0.0";
const GRID_IDENTIFY_PROTOCOL: &str = "/grid/id/1.0.0";

#[derive(NetworkBehaviour)]
struct RelayBehaviour {
    relay: relay::Behaviour,
    identify: identify::Behaviour,
    kademlia: kad::Behaviour<kad::store::MemoryStore>,
    ping: ping::Behaviour,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let env_map = current_env();
    let config = parse_config(&cli, &env_map)?;

    let log_filter = config
        .log_filter
        .clone()
        .or_else(|| std::env::var("RUST_LOG").ok())
        .unwrap_or_else(|| "info".to_string());

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_new(&log_filter)
                .context("invalid effective log filter")?,
        )
        .init();

    info!(
        listen = %config.listen,
        relay_max_reservations = ?config.max_reservations,
        relay_max_circuits = ?config.max_circuits,
        relay_max_circuit_duration = ?config.max_circuit_duration,
        relay_max_circuit_bytes = config.max_circuit_bytes,
        log_filter = %log_filter,
        "starting grid-relayd"
    );

    let key_file = config.key_file.clone();
    let key = tokio::task::spawn_blocking(move || load_or_generate_keypair(&key_file))
        .await
        .context("keypair task panicked")??;
    let mut swarm = libp2p::SwarmBuilder::with_existing_identity(key)
        .with_tokio()
        .with_tcp(
            libp2p::tcp::Config::default(),
            libp2p::noise::Config::new,
            libp2p::yamux::Config::default,
        )
        .context("failed to build TCP transport")?
        .with_quic()
        .with_behaviour(|key| {
            let peer_id = key.public().to_peer_id();
            // INVARIANT: GRID_KAD_PROTOCOL is a well-formed static protocol string.
            let mut kad_config = kad::Config::new(
                StreamProtocol::try_from_owned(GRID_KAD_PROTOCOL.to_string())
                    .expect("valid protocol name"),
            );
            kad_config.set_query_timeout(Duration::from_secs(60));
            let store = kad::store::MemoryStore::new(peer_id);
            let mut kademlia = kad::Behaviour::with_config(peer_id, store, kad_config);
            kademlia.set_mode(Some(kad::Mode::Server));

            let default_relay = relay::Config::default();
            let relay_config = relay::Config {
                reservation_duration: Duration::from_secs(60 * 60),
                max_circuit_duration: config.max_circuit_duration,
                max_circuit_bytes: config.max_circuit_bytes,
                max_reservations: config
                    .max_reservations
                    .unwrap_or(default_relay.max_reservations),
                max_circuits: config.max_circuits.unwrap_or(512),
                max_circuits_per_peer: 16,
                ..default_relay
            };

            info!(
                max_reservations = relay_config.max_reservations,
                max_circuits = relay_config.max_circuits,
                max_circuits_per_peer = relay_config.max_circuits_per_peer,
                max_circuit_duration = ?relay_config.max_circuit_duration,
                max_circuit_bytes = relay_config.max_circuit_bytes,
                reservation_duration = ?relay_config.reservation_duration,
                "relay config"
            );

            RelayBehaviour {
                relay: relay::Behaviour::new(peer_id, relay_config),
                identify: identify::Behaviour::new(
                    identify::Config::new(GRID_IDENTIFY_PROTOCOL.to_string(), key.public())
                        .with_push_listen_addr_updates(true),
                ),
                kademlia,
                ping: ping::Behaviour::new(ping::Config::new()),
            }
        })
        .context("failed to build relay behaviour")?
        .with_swarm_config(|cfg| cfg.with_idle_connection_timeout(Duration::from_secs(7200)))
        .build();

    let local_peer_id = *swarm.local_peer_id();
    info!(%local_peer_id, "relay peer ID");

    swarm
        .listen_on(config.listen.clone())
        .context("failed to start listener")?;

    let mut relay_external_addrs: Vec<Multiaddr> = Vec::new();
    let mut connected_peer_ids: HashSet<PeerId> = HashSet::new();
    let mut reserved_peer_ids: HashSet<PeerId> = HashSet::new();

    loop {
        match swarm.next().await {
            Some(SwarmEvent::NewListenAddr { address, .. }) => {
                let full = address
                    .clone()
                    .with(libp2p::multiaddr::Protocol::P2p(local_peer_id));
                info!(%address, %full, "relay listening");
            }
            Some(SwarmEvent::ConnectionEstablished {
                peer_id, endpoint, ..
            }) => {
                let addr = endpoint.get_remote_address().clone();
                info!(
                    %peer_id,
                    remote_addr = %addr,
                    direction = ?endpoint,
                    "peer connected"
                );
                let normalized = normalize_multiaddr(&addr);
                if is_globally_routable(&normalized) {
                    swarm
                        .behaviour_mut()
                        .kademlia
                        .add_address(&peer_id, normalized);
                }
                connected_peer_ids.insert(peer_id);
                info!(
                    connected_count = connected_peer_ids.len(),
                    external_addrs = relay_external_addrs.len(),
                    "peer roster updated (circuit addrs deferred until reservation)"
                );
            }
            Some(SwarmEvent::ConnectionClosed {
                peer_id,
                num_established,
                ..
            }) => {
                if num_established == 0 {
                    connected_peer_ids.remove(&peer_id);
                    let had_reservation = reserved_peer_ids.remove(&peer_id);
                    swarm.behaviour_mut().kademlia.remove_peer(&peer_id);
                    info!(
                        %peer_id,
                        had_reservation,
                        connected_count = connected_peer_ids.len(),
                        reserved_count = reserved_peer_ids.len(),
                        "peer fully disconnected, removed from kademlia"
                    );
                } else {
                    debug!(
                        %peer_id,
                        remaining = num_established,
                        "connection closed (peer still has other connections)"
                    );
                }
            }
            Some(SwarmEvent::OutgoingConnectionError { peer_id, error, .. }) => {
                warn!(
                    peer_id = ?peer_id,
                    error = %error,
                    "outgoing connection failed"
                );
                if let Some(failed_peer) = peer_id {
                    if !connected_peer_ids.contains(&failed_peer) {
                        swarm.behaviour_mut().kademlia.remove_peer(&failed_peer);
                        debug!(%failed_peer, "removed unreachable peer from kademlia");
                    }
                }
            }
            Some(SwarmEvent::Behaviour(event)) => match event {
                RelayBehaviourEvent::Identify(identify::Event::Received {
                    peer_id, info, ..
                }) => {
                    info!(
                        %peer_id,
                        listen_addrs = ?info.listen_addrs,
                        observed = %info.observed_addr,
                        protocols = ?info.protocols,
                        "identify received"
                    );
                    ingest_identify_update(&mut swarm, local_peer_id, &peer_id, &info);
                    ingest_circuit_addrs(
                        &mut swarm,
                        &peer_id,
                        &info.observed_addr,
                        local_peer_id,
                        &mut relay_external_addrs,
                        &reserved_peer_ids,
                    );
                }
                RelayBehaviourEvent::Identify(identify::Event::Pushed {
                    peer_id, info, ..
                }) => {
                    debug!(
                        %peer_id,
                        listen_addrs = ?info.listen_addrs,
                        observed = %info.observed_addr,
                        "identify pushed"
                    );
                    ingest_identify_update(&mut swarm, local_peer_id, &peer_id, &info);
                    ingest_circuit_addrs(
                        &mut swarm,
                        &peer_id,
                        &info.observed_addr,
                        local_peer_id,
                        &mut relay_external_addrs,
                        &reserved_peer_ids,
                    );
                }
                RelayBehaviourEvent::Identify(ref ev) => {
                    debug!(?ev, "identify event");
                }
                RelayBehaviourEvent::Relay(relay::Event::ReservationReqAccepted {
                    src_peer_id,
                    ..
                }) => {
                    reserved_peer_ids.insert(src_peer_id);
                    for ext_addr in &relay_external_addrs {
                        let circuit = strip_p2p_suffix(ext_addr)
                            .with(libp2p::multiaddr::Protocol::P2p(local_peer_id))
                            .with(libp2p::multiaddr::Protocol::P2pCircuit)
                            .with(libp2p::multiaddr::Protocol::P2p(src_peer_id));
                        debug!(
                            %src_peer_id,
                            %circuit,
                            "registered circuit addr in kademlia (reservation accepted)"
                        );
                        swarm
                            .behaviour_mut()
                            .kademlia
                            .add_address(&src_peer_id, circuit);
                    }
                    info!(
                        %src_peer_id,
                        reserved_count = reserved_peer_ids.len(),
                        "relay reservation accepted, circuit addrs registered"
                    );
                }
                RelayBehaviourEvent::Relay(relay::Event::ReservationReqDenied {
                    src_peer_id,
                    ..
                }) => {
                    reserved_peer_ids.remove(&src_peer_id);
                    swarm.behaviour_mut().kademlia.remove_peer(&src_peer_id);
                    warn!(%src_peer_id, "relay reservation DENIED, removed from kademlia");
                }
                RelayBehaviourEvent::Relay(relay::Event::CircuitReqAccepted {
                    src_peer_id,
                    dst_peer_id,
                    ..
                }) => {
                    info!(
                        %src_peer_id,
                        %dst_peer_id,
                        "relay circuit opened"
                    );
                }
                RelayBehaviourEvent::Relay(relay::Event::CircuitReqDenied {
                    src_peer_id,
                    dst_peer_id,
                    ..
                }) => {
                    warn!(
                        %src_peer_id,
                        %dst_peer_id,
                        "relay circuit DENIED"
                    );
                }
                RelayBehaviourEvent::Relay(ref ev) => {
                    debug!(?ev, "relay event");
                }
                RelayBehaviourEvent::Kademlia(kad::Event::RoutingUpdated {
                    peer,
                    ref addresses,
                    ..
                }) => {
                    let addrs: Vec<_> = addresses.iter().collect();
                    debug!(
                        %peer,
                        addresses = ?addrs,
                        "kademlia routing updated"
                    );
                }
                RelayBehaviourEvent::Kademlia(kad::Event::OutboundQueryProgressed {
                    ref result,
                    ..
                }) => {
                    debug!(?result, "kademlia query progressed");
                }
                RelayBehaviourEvent::Kademlia(ref ev) => {
                    debug!(?ev, "kademlia event");
                }
                RelayBehaviourEvent::Ping(ref ev) => {
                    debug!(?ev, "ping event");
                }
            },
            Some(SwarmEvent::IncomingConnectionError {
                send_back_addr,
                error,
                ..
            }) => {
                warn!(
                    %send_back_addr,
                    error = %error,
                    "incoming connection error"
                );
            }
            Some(other) => {
                debug!(?other, "swarm event");
            }
            None => break,
        }
    }

    Ok(())
}

/// Ingest the identify observed address as our own external address.
///
/// Peer-reported `listen_addrs` are intentionally NOT added to Kademlia here.
/// NAT-ed peers report dozens of stale ephemeral port mappings that pollute
/// the DHT and cause dial storms across the network. The verified connection
/// address is already added in the `ConnectionEstablished` handler.
fn ingest_identify_update(
    swarm: &mut libp2p::Swarm<RelayBehaviour>,
    local_peer_id: libp2p::PeerId,
    peer_id: &libp2p::PeerId,
    info: &identify::Info,
) {
    debug!(
        %peer_id,
        observed = %info.observed_addr,
        listen_addrs = info.listen_addrs.len(),
        "ingesting identify: adding external addr"
    );
    if is_globally_routable(&info.observed_addr) {
        swarm.add_external_address(info.observed_addr.clone());
    }

    // Also ingest relay-circuit listen addresses advertised by this peer.
    // We intentionally ignore direct listen_addrs here (they can be stale NAT
    // ephemeral ports), but valid `.../p2p/<this-relay>/p2p-circuit/p2p/<peer>`
    // addresses are high-signal and required for relay-routed discovery.
    for advertised in &info.listen_addrs {
        let normalized = normalize_multiaddr(advertised);
        if is_peer_circuit_addr_via_relay(&normalized, *peer_id, local_peer_id) {
            debug!(
                %peer_id,
                %normalized,
                "ingesting identify circuit listen addr into kademlia"
            );
            swarm
                .behaviour_mut()
                .kademlia
                .add_address(peer_id, normalized);
        }
    }
}

/// Register relay circuit addresses for the identified peer in the Kademlia
/// routing table so other nodes can discover a relay-routed path to it.
///
/// When a new external address is learned, retroactively registers circuit
/// addresses for all currently connected peers under that address.
fn ingest_circuit_addrs(
    swarm: &mut libp2p::Swarm<RelayBehaviour>,
    peer_id: &PeerId,
    observed_addr: &Multiaddr,
    local_peer_id: PeerId,
    relay_external_addrs: &mut Vec<Multiaddr>,
    reserved_peer_ids: &HashSet<PeerId>,
) {
    if !is_globally_routable(observed_addr) {
        debug!(
            %observed_addr,
            "ignoring non-routable observed address for circuit registration"
        );
        return;
    }

    let is_new_ext = !relay_external_addrs.contains(observed_addr);
    if is_new_ext {
        info!(
            %observed_addr,
            total_external = relay_external_addrs.len() + 1,
            "new external address learned"
        );
        relay_external_addrs.push(observed_addr.clone());
    }

    if reserved_peer_ids.contains(peer_id) {
        for ext_addr in relay_external_addrs.iter() {
            let circuit = strip_p2p_suffix(ext_addr)
                .with(libp2p::multiaddr::Protocol::P2p(local_peer_id))
                .with(libp2p::multiaddr::Protocol::P2pCircuit)
                .with(libp2p::multiaddr::Protocol::P2p(*peer_id));
            debug!(
                %peer_id,
                %circuit,
                "adding circuit addr to kademlia for reserved peer"
            );
            swarm.behaviour_mut().kademlia.add_address(peer_id, circuit);
        }
    }

    if is_new_ext {
        info!(
            %observed_addr,
            reserved_peers = reserved_peer_ids.len(),
            "backfilling circuit addrs for reserved peers under new external addr"
        );
        for &reserved_peer in reserved_peer_ids {
            let circuit = strip_p2p_suffix(observed_addr)
                .with(libp2p::multiaddr::Protocol::P2p(local_peer_id))
                .with(libp2p::multiaddr::Protocol::P2pCircuit)
                .with(libp2p::multiaddr::Protocol::P2p(reserved_peer));
            debug!(
                %reserved_peer,
                %circuit,
                "backfill: adding circuit addr to kademlia"
            );
            swarm
                .behaviour_mut()
                .kademlia
                .add_address(&reserved_peer, circuit);
        }
    }
}
