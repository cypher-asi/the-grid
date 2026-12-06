//! [`NetworkService`]: the typed API over one z2z [`Node`].

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use grid_core::{DirectMessage, DirectMessageAck, SectorRequest, SectorResponse};
use tokio::sync::mpsc;
use tokio::task::{JoinError, JoinSet};
use tracing::{info, warn};
use z2z::{Channel, ChannelConfig, Node, NodeConfig, PeersConfig};

use crate::inbound::{active_peer, channel_policy, map_event, Topics};
use crate::peers::PeerBook;
use crate::reqres::encode_response;
use crate::tasks::{self, TaskOutput};
use crate::{
    Addr, NetworkConfig, NetworkError, NetworkEvent, NodeKey, OutboundRequestId, ResponseChannel,
    ZodeId,
};

/// Relay events buffered before the relay loops wait for the application.
const RELAY_EVENT_QUEUE: usize = 64;

/// The Grid network service: one z2z node plus typed sector, direct and
/// gossip APIs.
///
/// The caller drives it by calling [`next_event`](Self::next_event) in a
/// loop; outbound requests run as background tasks and their results come
/// back as events.
///
/// Gossip topics map to z2z **public** channels (`Channel::public(topic)`).
/// Sector-level confidentiality lives in the writer-signed
/// `GossipSectorAppend` payload (its entry is already ciphertext in
/// encrypted mode); the z2z channel only labels the topic and never
/// encrypts.
pub struct NetworkService {
    /// `None` after [`close`](Self::close).
    node: Option<Arc<Node>>,
    key: Arc<NodeKey>,
    local: ZodeId,
    topics: Topics,
    tasks: JoinSet<TaskOutput>,
    relay_rx: mpsc::Receiver<NetworkEvent>,
    /// Kept so `relay_rx` never reports closed while the service lives.
    relay_tx: mpsc::Sender<NetworkEvent>,
    pending: VecDeque<NetworkEvent>,
    book: PeerBook,
    next_request: u64,
}

enum Next {
    Node(z2z::Event),
    Task(Result<TaskOutput, JoinError>),
    Relay(NetworkEvent),
}

impl NetworkService {
    /// Start the node: bind the listeners, start dialing bootstrap peers
    /// and reserve on every relay. One [`NetworkEvent::ListenAddress`] per
    /// listener is queued for [`next_event`](Self::next_event).
    pub async fn new(config: NetworkConfig) -> Result<Self, NetworkError> {
        let key = Arc::new(match config.key.clone() {
            Some(key) => key,
            None => NodeKey::generate()?,
        });
        let topics = Topics::default();
        let node_config = node_config(&config, &topics);
        let node = Node::start(node_config, key.clone())
            .await
            .map_err(|e| NetworkError::Transport(e.to_string()))?;
        let node = Arc::new(node);
        let (relay_tx, relay_rx) = mpsc::channel(RELAY_EVENT_QUEUE);
        let mut svc = Self {
            local: node.node_id(),
            pending: node
                .local_addrs()
                .into_iter()
                .map(NetworkEvent::ListenAddress)
                .collect(),
            node: Some(node),
            key,
            topics,
            tasks: JoinSet::new(),
            relay_rx,
            relay_tx,
            book: PeerBook::default(),
            next_request: 0,
        };
        svc.start_relays(&config.relays);
        info!(
            zode_id = %crate::format_zode_id(&svc.local),
            listen = config.listen.len(),
            bootstrap = config.bootstrap.len(),
            relays = config.relays.len(),
            "network service started"
        );
        Ok(svc)
    }

    fn start_relays(&mut self, relays: &[Addr]) {
        let Some(node) = &self.node else { return };
        for relay in relays {
            let weak = Arc::downgrade(node);
            let tx = self.relay_tx.clone();
            self.tasks.spawn(tasks::relay_loop(weak, relay.clone(), tx));
        }
    }

    /// Stop every background task, close every connection and stop the
    /// listeners so their ports can be bound again. Later calls fail with
    /// [`NetworkError::Closed`] or return nothing.
    pub async fn close(&mut self) {
        self.tasks.shutdown().await;
        if let Some(node) = self.node.take() {
            for peer in node.peers() {
                node.disconnect(&peer);
            }
            drop(node);
            // Let the runtime drop the aborted accept tasks (and sockets).
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        self.pending.clear();
    }

    fn node(&self) -> Result<&Arc<Node>, NetworkError> {
        self.node.as_ref().ok_or(NetworkError::Closed)
    }

    /// The local Zode id.
    pub fn local_zode_id(&self) -> &ZodeId {
        &self.local
    }

    /// The node's identity key (persist [`NodeKey::seed`] to keep it).
    pub fn node_key(&self) -> &NodeKey {
        &self.key
    }

    /// Subscribe to a gossip topic (e.g. `"prog/{program_id_hex}"`).
    /// Subscribing twice is not an error.
    pub fn subscribe(&mut self, topic: &str) -> Result<(), NetworkError> {
        let channel = Channel::public(topic);
        // Insert first so a message racing the announcement is not dropped
        // by the policy hook.
        self.topics.insert(channel.id(), topic);
        if let Err(e) = self.node()?.subscribe(&channel) {
            self.topics.remove(&channel.id());
            return Err(NetworkError::Subscription(e.to_string()));
        }
        Ok(())
    }

    /// Unsubscribe from a gossip topic.
    pub fn unsubscribe(&mut self, topic: &str) -> Result<(), NetworkError> {
        let channel = Channel::public(topic);
        if !self.node()?.unsubscribe(&channel) {
            return Err(NetworkError::Subscription("not subscribed to topic".into()));
        }
        self.topics.remove(&channel.id());
        Ok(())
    }

    /// Sign `data` and send it to every connected peer subscribed to
    /// `topic`. Succeeds with no subscribed peers (the message is dropped).
    pub fn publish(&mut self, topic: &str, data: Vec<u8>) -> Result<(), NetworkError> {
        self.node()?
            .publish(&Channel::public(topic), &data)
            .map(|_| ())
            .map_err(|e| NetworkError::Publish(e.to_string()))
    }

    fn next_request_id(&mut self) -> OutboundRequestId {
        self.next_request = self.next_request.wrapping_add(1);
        OutboundRequestId(self.next_request)
    }

    /// Send a sector request to a connected peer. The result arrives as
    /// [`NetworkEvent::SectorRequestResult`] or
    /// [`NetworkEvent::SectorOutboundFailure`] with the returned id.
    pub fn send_sector_request(
        &mut self,
        peer: &ZodeId,
        request: SectorRequest,
    ) -> OutboundRequestId {
        let request_id = self.next_request_id();
        match self.node.clone() {
            Some(node) => {
                let task = tasks::sector_request(node, *peer, request_id, request);
                self.tasks.spawn(task);
            }
            None => self.pending.push_back(NetworkEvent::SectorOutboundFailure {
                peer: *peer,
                request_id,
                error: NetworkError::Closed.to_string(),
            }),
        }
        request_id
    }

    /// Answer an incoming sector request.
    pub fn send_sector_response(
        &mut self,
        channel: ResponseChannel<SectorResponse>,
        response: SectorResponse,
    ) -> Result<(), NetworkError> {
        self.respond(channel, &response)
    }

    /// Send a direct message to a connected peer. The result arrives as
    /// [`NetworkEvent::DirectMessageResult`] or
    /// [`NetworkEvent::DirectMessageFailure`] with the returned id.
    pub fn send_direct(&mut self, peer: &ZodeId, message: DirectMessage) -> OutboundRequestId {
        let request_id = self.next_request_id();
        match self.node.clone() {
            Some(node) => {
                let task = tasks::direct_request(node, *peer, request_id, message);
                self.tasks.spawn(task);
            }
            None => self.pending.push_back(NetworkEvent::DirectMessageFailure {
                peer: *peer,
                request_id,
                error: NetworkError::Closed.to_string(),
            }),
        }
        request_id
    }

    /// Acknowledge an incoming direct message.
    pub fn send_direct_ack(
        &mut self,
        channel: ResponseChannel<DirectMessageAck>,
        ack: DirectMessageAck,
    ) -> Result<(), NetworkError> {
        self.respond(channel, &ack)
    }

    /// Encode now (so encoding errors reach the caller) and send in the
    /// background. On error the dropped channel sends an error response.
    fn respond<T: serde::Serialize>(
        &mut self,
        channel: ResponseChannel<T>,
        value: &T,
    ) -> Result<(), NetworkError> {
        self.node()?;
        let body = encode_response(value)?;
        self.tasks
            .spawn(tasks::respond(channel.into_responder(), body));
        Ok(())
    }

    /// Currently connected peers.
    pub fn connected_peers(&self) -> Vec<ZodeId> {
        self.node.as_ref().map(|n| n.peers()).unwrap_or_default()
    }

    /// Connected peers with their known dialable addresses (from their
    /// signed peer records and successful dials), for a peer cache.
    pub fn connected_peers_with_addrs(&self) -> Vec<(ZodeId, Vec<Addr>)> {
        let mut known = self.known_addrs();
        self.connected_peers()
            .into_iter()
            .map(|peer| (peer, known.remove(&peer).unwrap_or_default()))
            .collect()
    }

    /// Milliseconds since the last traffic (connection, request, response
    /// or delivered gossip) with each connected peer.
    pub fn peer_last_activity_millis(&self) -> HashMap<ZodeId, u64> {
        self.book.last_activity_millis()
    }

    /// Every known peer address, connected or not.
    pub fn all_known_peer_addrs(&self) -> Vec<(ZodeId, Vec<Addr>)> {
        self.known_addrs().into_iter().collect()
    }

    /// Every known peer address as a `z2z://` string.
    pub fn peer_addr_strings(&self) -> Vec<String> {
        self.known_addrs()
            .into_values()
            .flatten()
            .map(|a| a.to_string())
            .collect()
    }

    fn known_addrs(&self) -> HashMap<ZodeId, Vec<Addr>> {
        let records = self
            .node
            .as_ref()
            .map(|n| n.known_peers())
            .unwrap_or_default();
        let mut known = self.book.known_addrs(&records);
        known.remove(&self.local);
        known
    }

    /// The bound listen addresses plus the relayed and advertised addresses
    /// in this node's signed peer record.
    pub fn listen_addresses(&self) -> Vec<Addr> {
        let Some(node) = &self.node else {
            return Vec::new();
        };
        let mut addrs = node.local_addrs();
        for addr in node.local_record().addrs() {
            if !addrs.contains(addr) {
                addrs.push(addr.clone());
            }
        }
        addrs
    }

    /// Dial `addr` (direct or relayed) in the background. Success shows as
    /// [`NetworkEvent::PeerConnected`], failure as
    /// [`NetworkEvent::ConnectionFailed`].
    pub fn dial(&mut self, addr: Addr) -> Result<(), NetworkError> {
        let node = self.node()?.clone();
        if addr.node() == self.local {
            return Err(NetworkError::Dial("cannot dial this node itself".into()));
        }
        self.book.on_dial_started(addr.clone());
        self.tasks.spawn(tasks::dial(node, addr));
        Ok(())
    }

    /// The remote socket address of a connected peer.
    pub fn peer_remote_addr(&self, peer: &ZodeId) -> Option<std::net::SocketAddr> {
        self.book.remote(peer)
    }

    /// The next network event. Cancel-safe. Returns `None` once the service
    /// is closed.
    pub async fn next_event(&mut self) -> Option<NetworkEvent> {
        loop {
            if let Some(ev) = self.pending.pop_front() {
                return Some(ev);
            }
            let node = self.node.clone()?;
            let next = tokio::select! {
                ev = node.next_event() => Next::Node(ev),
                Some(out) = self.tasks.join_next(), if !self.tasks.is_empty() => Next::Task(out),
                Some(ev) = self.relay_rx.recv() => Next::Relay(ev),
            };
            if let Some(ev) = self.handle(next) {
                return Some(ev);
            }
        }
    }

    fn handle(&mut self, next: Next) -> Option<NetworkEvent> {
        match next {
            Next::Node(ev) => self.on_node_event(ev),
            Next::Task(Ok(out)) => self.on_task(out),
            Next::Task(Err(e)) => {
                if e.is_panic() {
                    warn!(error = %e, "network task panicked");
                }
                None
            }
            Next::Relay(ev) => Some(ev),
        }
    }

    fn on_node_event(&mut self, event: z2z::Event) -> Option<NetworkEvent> {
        match &event {
            z2z::Event::PeerConnected { peer, addr } => self.book.on_connected(*peer, *addr),
            z2z::Event::PeerDisconnected { peer } => self.book.on_disconnected(peer),
            other => {
                if let Some(peer) = active_peer(other) {
                    self.book.touch(&peer);
                }
            }
        }
        map_event(event, &self.topics)
    }

    fn on_task(&mut self, out: TaskOutput) -> Option<NetworkEvent> {
        match out {
            TaskOutput::Event(ev) => {
                if let Some(peer) = result_peer(&ev) {
                    self.book.touch(&peer);
                }
                Some(ev)
            }
            TaskOutput::Dialed(addr) => {
                self.book.on_dial_finished(&addr.node());
                self.book.on_dialed(addr);
                None
            }
            TaskOutput::DialFailed(peer) => {
                self.book.on_dial_finished(&peer);
                None
            }
            TaskOutput::Nothing => None,
        }
    }
}

/// The peer that answered a successful outbound request.
fn result_peer(event: &NetworkEvent) -> Option<ZodeId> {
    match event {
        NetworkEvent::SectorRequestResult { peer, .. }
        | NetworkEvent::DirectMessageResult { peer, .. } => Some(*peer),
        _ => None,
    }
}

/// The z2z node configuration for `config`.
fn node_config(config: &NetworkConfig, topics: &Topics) -> NodeConfig {
    let policy = config
        .gossip_policy
        .clone()
        .map(|p| channel_policy(topics.clone(), p));
    NodeConfig {
        listen: config.listen.clone(),
        policy,
        channel: ChannelConfig {
            max_body: crate::MAX_GOSSIP_BODY,
            ..ChannelConfig::default()
        },
        peers: PeersConfig {
            bootstrap: config.bootstrap.clone(),
            target_peers: config.target_peers,
            allow_private_addrs: config.allow_private_addrs,
            ..PeersConfig::default()
        },
        ..NodeConfig::default()
    }
}

impl std::fmt::Debug for NetworkService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetworkService")
            .field("zode_id", &self.local)
            .field("closed", &self.node.is_none())
            .finish_non_exhaustive()
    }
}
