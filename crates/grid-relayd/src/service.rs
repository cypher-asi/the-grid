//! The relay service: a z2z node with the relay server enabled.
//!
//! The node listens on one TCP address, accepts reservations and circuits
//! under the configured limits, answers peer exchange (so zodes learn each
//! other's relayed addresses) and never dials out. Peers run the z2z
//! handshake end to end through a circuit, so the relay forwards only
//! ciphertext.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, Result};
use tokio::sync::oneshot;
use tracing::{debug, info, warn};
use z2z::{Addr, Event, Host, Node, NodeConfig, NodeId};

use crate::config::RelaydConfig;
use crate::identity::{load_key, load_or_generate_key};

/// The relay's z2z address for `node` listening on port `port`, if the host
/// zodes should dial is known: the public host, else a specific listen IP.
pub(crate) fn relay_addr(config: &RelaydConfig, node: NodeId, port: u16) -> Option<Addr> {
    if port == 0 {
        return None;
    }
    let host = match &config.public_host {
        Some(host) => host.clone(),
        None if config.listen.ip().is_unspecified() => return None,
        None => Host::Ip(config.listen.ip()),
    };
    Some(Addr::Direct { node, host, port })
}

/// The text `--print-addr` prints: the node id of the existing key file and
/// the relay's z2z address, when the host is known.
pub(crate) fn print_addr_text(config: &RelaydConfig) -> Result<String> {
    if !config.key_file.exists() {
        anyhow::bail!(
            "key file {} does not exist; start the relay once (as the service user) to create it",
            config.key_file.display()
        );
    }
    let node = load_key(&config.key_file)?.node_id();
    let mut out = format!("node id: {node}\n");
    match relay_addr(config, node, config.listen.port()) {
        Some(addr) => out.push_str(&format!("address: {addr}\n")),
        None => out.push_str(&format!(
            "address: unknown, pass --public-host (listen address {} has no public host)\n",
            config.listen
        )),
    }
    Ok(out)
}

/// The z2z node configuration of the relay.
fn node_config(config: &RelaydConfig) -> NodeConfig {
    let mut c = NodeConfig {
        listen: vec![config.listen],
        max_inbound: config.max_inbound(),
        ..NodeConfig::default()
    };
    // A relay only answers: it never dials the peers it learns about.
    c.peers.target_peers = 0;
    if let (Some(Host::Ip(ip)), port) = (&config.public_host, config.listen.port()) {
        if port != 0 {
            c.peers.advertise = vec![SocketAddr::new(*ip, port)];
        }
    }
    c.relay.server = Some(config.server_config());
    c
}

/// Run the relay until `shutdown` completes.
///
/// Loads (or creates) the key file, starts the node and logs the relay's
/// z2z address. When `ready` is given it receives an address of the
/// running relay that can be dialed (the public address, else the bound
/// listen address).
pub(crate) async fn run(
    config: RelaydConfig,
    ready: Option<oneshot::Sender<Addr>>,
    shutdown: impl Future<Output = ()>,
) -> Result<()> {
    let key_file = config.key_file.clone();
    let signer = tokio::task::spawn_blocking(move || load_or_generate_key(&key_file))
        .await
        .context("key loading task failed")??;
    let node_id = signer.node_id();

    let server = config.server_config();
    let node_config = node_config(&config);
    info!(
        max_reservations = server.max_reservations,
        max_circuits = server.max_circuits,
        max_circuits_per_peer = server.max_circuits_per_peer,
        max_circuit_duration = ?server.circuit_max_duration,
        max_circuit_bytes = server.circuit_max_bytes,
        reservation_ttl = ?server.reservation_ttl,
        max_inbound = node_config.max_inbound,
        "relay config"
    );
    let node = Node::start(node_config, Arc::new(signer) as Arc<dyn z2z::Signer>)
        .await
        .with_context(|| format!("failed to start the relay on {}", config.listen))?;

    let bound = node
        .local_addrs()
        .into_iter()
        .next()
        .context("the relay node has no listen address")?;
    let Addr::Direct { port, .. } = &bound else {
        anyhow::bail!("unexpected relayed listen address {bound}");
    };
    info!(%node_id, listen = %config.listen, bound = %bound, "relay listening");
    let public = relay_addr(&config, node_id, *port);
    match &public {
        Some(addr) => info!(%addr, "relay z2z address; zodes pass it as --relay <addr>"),
        None => warn!(
            %node_id,
            port,
            "relay listens on an unspecified address; set --public-host (GRID_RELAY_PUBLIC_HOST) \
             to log the full address. Zodes use z2z://{node_id}@<public host>:{port}"
        ),
    }
    if let Some(tx) = ready {
        let _ = tx.send(public.unwrap_or(bound));
    }

    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            () = &mut shutdown => break,
            event = node.next_event() => log_event(event),
        }
    }
    info!(%node_id, "relay shutting down");
    drop(node);
    Ok(())
}

fn log_event(event: Event) {
    match event {
        Event::PeerConnected { peer, addr } => debug!(%peer, %addr, "peer connected"),
        Event::PeerDisconnected { peer } => debug!(%peer, "peer disconnected"),
        Event::InboundRequest { peer, protocol, .. } => {
            // Dropping the responder declines the request.
            debug!(%peer, protocol, "declined request (the relay serves none)");
        }
        Event::ChannelMessage { sender, via, .. } => {
            debug!(%sender, %via, "ignored channel message");
        }
        Event::DialFailed { addr, error } => debug!(%addr, %error, "dial failed"),
    }
}

/// Wait for Ctrl-C or, on Unix, SIGTERM.
pub(crate) async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(e) = tokio::signal::ctrl_c().await {
            warn!(error = %e, "cannot listen for Ctrl-C");
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let term = async {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(e) => {
                warn!(error = %e, "cannot listen for SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => info!("received Ctrl-C"),
        () = term => info!("received SIGTERM"),
    }
}

#[cfg(test)]
mod tests;
