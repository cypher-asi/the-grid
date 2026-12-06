//! The node: listeners, the peer table, events and connection limits.

mod config;
mod peers;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::addr::{Addr, Host};
use crate::channel::state::ChannelState;
use crate::channel::ChannelId;
use crate::conn::ConnHandle;
use crate::error::Error;
use crate::identity::{NodeId, Signer};
use crate::limits::{lock, BanKey, BanTable};
use crate::peers::record::PeerRecord;
use crate::peers::store::{Inserted, PeerStore};
use crate::relay::RelayState;
use crate::reqres::Responder;
use crate::tcp::{dial_with, Connection, Listener};

pub use config::{ChannelConfig, NodeConfig, PeersConfig, MAX_BOOTSTRAP, MAX_LISTEN_ADDRS};

/// Something that happened on the node.
#[derive(Debug)]
pub enum Event {
    /// A peer is now connected (one connection per peer).
    PeerConnected {
        /// The authenticated peer.
        peer: NodeId,
        /// Its remote socket address.
        addr: SocketAddr,
    },
    /// The peer's connection closed.
    PeerDisconnected {
        /// The peer.
        peer: NodeId,
    },
    /// A request from a connected peer. Answer through `responder`;
    /// dropping it sends an error response.
    InboundRequest {
        /// The handshake-authenticated sender.
        peer: NodeId,
        /// Application protocol.
        protocol: u16,
        /// Request body.
        body: Vec<u8>,
        /// Answers the request.
        responder: Responder,
    },
    /// A verified channel message on a subscribed channel.
    ChannelMessage {
        /// The channel.
        channel: ChannelId,
        /// The signing sender.
        sender: NodeId,
        /// The body.
        body: Vec<u8>,
        /// The peer that delivered it.
        via: NodeId,
    },
    /// A [`Node::dial`] failed (the caller also gets the error).
    DialFailed {
        /// The address dialed.
        addr: Addr,
        /// Why it failed.
        error: Error,
    },
}

/// State shared by the node handle and every connection task.
pub(crate) struct Shared {
    pub(crate) config: NodeConfig,
    pub(crate) local: NodeId,
    pub(crate) local_key: Arc<[u8]>,
    pub(crate) signer: Arc<dyn Signer>,
    pub(crate) channels: ChannelState,
    events: mpsc::Sender<Event>,
    /// Lock order: `channels.subs`, then `peers`, then `bans`. `store` may
    /// be held while taking `peers` or `bans`, never the reverse; `own` is
    /// never held with another lock.
    peers: Mutex<std::collections::HashMap<NodeId, ConnHandle>>,
    bans: Mutex<BanTable>,
    /// Known peer records and dial backoff.
    pub(crate) store: Mutex<PeerStore>,
    /// This node's signed record.
    pub(crate) own: Mutex<PeerRecord>,
    /// Direct addresses advertised in the record.
    pub(crate) advertised: Vec<Addr>,
    pub(crate) relay: RelayState,
    next_conn_id: AtomicU64,
    closed: AtomicBool,
}

impl Shared {
    /// Queue a data event; gives it back when the event queue is full.
    pub(crate) fn emit_data(&self, event: Event) -> Option<Event> {
        match self.events.try_send(event) {
            Ok(()) => None,
            Err(mpsc::error::TrySendError::Full(ev) | mpsc::error::TrySendError::Closed(ev)) => {
                Some(ev)
            }
        }
    }

    /// The registered connection to `peer`.
    pub(crate) fn conn(&self, peer: &NodeId) -> Option<ConnHandle> {
        lock(&self.peers).get(peer).cloned()
    }

    /// Every registered connection (bounded by the connection limits).
    pub(crate) fn conns(&self) -> Vec<ConnHandle> {
        lock(&self.peers).values().cloned().collect()
    }

    /// Outbound-queue slots kept free of best-effort channel traffic.
    pub(crate) fn lossy_reserve(&self) -> usize {
        self.config.outbound_queue / 4
    }

    /// Ban the connection's node id and IP and close it.
    pub(crate) fn ban(&self, conn: &ConnHandle) {
        let now = tokio::time::Instant::now();
        let until = now + self.config.ban_duration;
        let mut bans = lock(&self.bans);
        bans.ban(BanKey::Node(conn.peer), until, now);
        if conn.relay.is_none() {
            bans.ban(BanKey::Ip(conn.remote.ip()), until, now);
        }
        drop(bans);
        conn.kill();
    }

    /// Connected peers.
    pub(crate) fn peer_count(&self) -> usize {
        lock(&self.peers).len()
    }

    pub(crate) fn is_banned(&self, peer: &NodeId, ip: Option<std::net::IpAddr>) -> bool {
        let now = tokio::time::Instant::now();
        let bans = lock(&self.bans);
        bans.is_banned(&BanKey::Node(*peer), now)
            || ip.is_some_and(|ip| bans.is_banned(&BanKey::Ip(ip), now))
    }
}

/// A z2z node. Dropping it stops the listeners and closes every
/// connection.
pub struct Node {
    pub(crate) shared: Arc<Shared>,
    events: tokio::sync::Mutex<mpsc::Receiver<Event>>,
    local_addrs: Vec<Addr>,
    accept_tasks: Vec<JoinHandle<()>>,
}

impl Node {
    /// Validate `config`, bind every listen address and start accepting.
    pub async fn start(config: NodeConfig, signer: Arc<dyn Signer>) -> Result<Node, Error> {
        config.validate()?;
        let local_key: Arc<[u8]> = signer.verifying_key().into();
        let local = NodeId::from_verifying_key(&local_key);
        let (events_tx, events_rx) = mpsc::channel(config.event_queue);
        let mut listeners = Vec::with_capacity(config.listen.len());
        for addr in &config.listen {
            listeners
                .push(Listener::bind_with(*addr, Arc::clone(&signer), config.tcp.clone()).await?);
        }
        let local_addrs: Vec<Addr> = listeners
            .iter()
            .map(|l| Addr::Direct {
                node: local,
                host: Host::Ip(l.local_addr().ip()),
                port: l.local_addr().port(),
            })
            .collect();
        let advertised = crate::peers::advertised(&config, local, &local_addrs);
        let seq = config.clock.now_ms();
        let own = PeerRecord::sign(signer.as_ref(), advertised.clone(), seq)?;
        let shared = Arc::new(Shared {
            channels: ChannelState::new(&config.channel),
            bans: Mutex::new(BanTable::new(config.max_bans)),
            store: Mutex::new(PeerStore::new(
                config.peers.store_capacity,
                config.peers.backoff,
            )),
            own: Mutex::new(own),
            advertised,
            relay: RelayState::new(&config.relay),
            config,
            local,
            local_key,
            signer,
            events: events_tx,
            peers: Mutex::new(std::collections::HashMap::new()),
            next_conn_id: AtomicU64::new(0),
            closed: AtomicBool::new(false),
        });
        let mut accept_tasks: Vec<JoinHandle<()>> = listeners
            .into_iter()
            .map(|l| tokio::spawn(peers::accept_loop(Arc::clone(&shared), l)))
            .collect();
        accept_tasks.push(tokio::spawn(crate::peers::maintain(Arc::clone(&shared))));
        Ok(Node {
            shared,
            events: tokio::sync::Mutex::new(events_rx),
            local_addrs,
            accept_tasks,
        })
    }

    /// This node's id.
    pub fn node_id(&self) -> NodeId {
        self.shared.local
    }

    /// The bound listen addresses (an unspecified bind address is reported
    /// as is).
    pub fn local_addrs(&self) -> Vec<Addr> {
        self.local_addrs.clone()
    }

    /// Connect to `addr` unless already connected to its node. A relayed
    /// address connects to the relay first (if needed) and runs the
    /// handshake end to end through it. A failure is also reported as
    /// [`Event::DialFailed`] (best effort).
    pub async fn dial(&self, addr: &Addr) -> Result<NodeId, Error> {
        let res = self.dial_inner(addr).await;
        if let Err(error) = &res {
            let _ = self.shared.emit_data(Event::DialFailed {
                addr: addr.clone(),
                error: error.clone(),
            });
        }
        res
    }

    async fn dial_inner(&self, addr: &Addr) -> Result<NodeId, Error> {
        dial_addr(&self.shared, addr).await
    }

    /// Reserve a slot on the relay at `relay_addr` (a direct address),
    /// connecting to it if needed. Returns this node's relayed address,
    /// which is also added to its peer record. Peers dial that address to
    /// reach this node through the relay; the reservation lasts until the
    /// relay's TTL or until the connection to the relay closes (call again
    /// to renew).
    pub async fn reserve(&self, relay_addr: &Addr) -> Result<Addr, Error> {
        crate::relay::reserve(&self.shared, relay_addr).await
    }

    /// This node's current signed peer record.
    pub fn local_record(&self) -> PeerRecord {
        lock(&self.shared.own).clone()
    }

    /// Stored peer records (at most the store capacity).
    pub fn known_peers(&self) -> Vec<PeerRecord> {
        lock(&self.shared.store).records().cloned().collect()
    }

    /// Add a verified record learned out of band.
    pub fn add_peer_record(&self, record: PeerRecord) -> Inserted {
        if record.node_id() == self.shared.local {
            return Inserted::Stale;
        }
        lock(&self.shared.store).insert(record)
    }

    /// Ask a connected peer for its known peer records.
    pub fn request_peers(&self, peer: &NodeId) -> Result<(), Error> {
        let conn = self.shared.conn(peer).ok_or(Error::NotConnected(*peer))?;
        conn.tx
            .try_send(crate::conn::Outbound::Message {
                protocol: crate::PROTO_PEERS,
                body: crate::peers::request_message(),
            })
            .map_err(|_| Error::Limit("outbound queue"))
    }

    /// Connected peers.
    pub fn peers(&self) -> Vec<NodeId> {
        lock(&self.shared.peers).keys().copied().collect()
    }

    /// Close the connection to `peer`. Returns `false` if not connected.
    pub fn disconnect(&self, peer: &NodeId) -> bool {
        match self.shared.conn(peer) {
            Some(c) => {
                c.close();
                true
            }
            None => false,
        }
    }

    /// The next event. Cancel-safe.
    pub async fn next_event(&self) -> Event {
        let mut rx = self.events.lock().await;
        match rx.recv().await {
            Some(ev) => ev,
            // `shared` holds a sender, so this never happens.
            None => std::future::pending().await,
        }
    }
}

/// Dial `addr` (direct or relayed) and admit the connection.
pub(crate) async fn dial_addr(shared: &Arc<Shared>, addr: &Addr) -> Result<NodeId, Error> {
    if let Addr::Relayed { .. } = addr {
        let node = addr.node();
        precheck(shared, node)?;
        if shared.conn(&node).is_some() {
            return Ok(node);
        }
        return match crate::relay::dial_relayed(shared, addr).await {
            Err(_) if shared.conn(&node).is_some() => Ok(node),
            r => r,
        };
    }
    dial_direct(shared, addr).await
}

fn precheck(shared: &Shared, node: NodeId) -> Result<(), Error> {
    if node == shared.local {
        return Err(Error::Config("cannot dial this node itself"));
    }
    if shared.is_banned(&node, None) {
        return Err(Error::Banned(node));
    }
    if peers::outbound_count(shared) >= shared.config.max_outbound {
        return Err(Error::Limit("outbound connections"));
    }
    Ok(())
}

/// Dial a direct address and admit the connection.
pub(crate) async fn dial_direct(shared: &Arc<Shared>, addr: &Addr) -> Result<NodeId, Error> {
    let node = addr.node();
    if node == shared.local {
        return Err(Error::Config("cannot dial this node itself"));
    }
    if shared.is_banned(&node, None) {
        return Err(Error::Banned(node));
    }
    if shared.conn(&node).is_some() {
        return Ok(node);
    }
    if peers::outbound_count(shared) >= shared.config.max_outbound {
        return Err(Error::Limit("outbound connections"));
    }
    let conn = dial_with(addr, shared.signer.as_ref(), &shared.config.tcp).await?;
    match peers::admit(shared, conn, true) {
        Ok(()) => Ok(node),
        // Simultaneous dial: the connection kept is the other one.
        Err(_) if shared.conn(&node).is_some() => Ok(node),
        Err(e) => Err(e),
    }
}

/// Admit an authenticated connection (used by the relay client).
pub(crate) fn admit_conn(
    shared: &Arc<Shared>,
    conn: Connection,
    outbound: bool,
) -> Result<(), Error> {
    peers::admit(shared, conn, outbound)
}

impl Drop for Node {
    fn drop(&mut self) {
        self.shared.closed.store(true, Ordering::SeqCst);
        for t in &self.accept_tasks {
            t.abort();
        }
        for c in self.shared.conns() {
            c.kill();
        }
    }
}

impl std::fmt::Debug for Node {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Node")
            .field("node_id", &self.shared.local)
            .field("local_addrs", &self.local_addrs)
            .finish_non_exhaustive()
    }
}
