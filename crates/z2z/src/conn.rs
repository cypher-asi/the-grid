//! One task group per connection.
//!
//! The reader owns the [`RecordReader`]: it answers control messages,
//! closes the connection after `idle_timeout` without a complete message and
//! routes request/response and channel messages into two bounded per-protocol
//! queues (a full queue stops reading, which pushes back on the peer over
//! TCP). The writer owns the [`RecordWriter`], drains a bounded outbound
//! queue, sends a keepalive after `keepalive` without sending and tracks
//! which sender keys it has sent on this connection. When any task of the
//! group ends, the whole group is torn down.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{mpsc, Notify};
use tokio::task::JoinSet;

use crate::channel::envelope::sender_key_message;
use crate::channel::ChannelId;
use crate::error::Error;
use crate::identity::NodeId;
use crate::limits::{lock, FifoMap};
use crate::record::{RecordReader, RecordWriter};
use crate::reqres::ReqresState;
use crate::tcp::{BoxRead, BoxWrite, Connection};
use crate::{PROTO_CHANNEL, PROTO_CONTROL, PROTO_PEERS, PROTO_RELAY, PROTO_REQRES};

/// Control body: keepalive.
pub(crate) const CTRL_KEEPALIVE: u8 = 0x01;
/// Control body: orderly close.
pub(crate) const CTRL_CLOSE: u8 = 0x02;
/// Sender keys a writer remembers having sent per connection; receivers
/// keep at least this many (spec: `SENDER_KEYS_PER_CONN`).
pub(crate) const SENDER_KEYS_PER_CONN: usize = 128;

/// Something to send on a connection.
pub(crate) enum Outbound {
    /// One whole message.
    Message { protocol: u16, body: Vec<u8> },
    /// A channel message (kind byte and envelope) authored by `sender`;
    /// the writer sends `key` first if this connection has not had it.
    Envelope {
        msg: Arc<[u8]>,
        sender: NodeId,
        key: Arc<[u8]>,
    },
    /// Send a close control message and stop.
    Close,
}

/// Shared state of one connection.
pub(crate) struct ConnInner {
    pub(crate) id: u64,
    pub(crate) peer: NodeId,
    pub(crate) peer_key: Arc<[u8]>,
    pub(crate) remote: SocketAddr,
    /// The relay carrying this connection, if relayed (`remote` is then
    /// the relay's address).
    pub(crate) relay: Option<NodeId>,
    /// Whether this node dialed.
    pub(crate) outbound: bool,
    /// Whether the application has been told this peer is connected through
    /// this connection (a `PeerDisconnected` is owed on close).
    pub(crate) active: AtomicBool,
    pub(crate) tx: mpsc::Sender<Outbound>,
    kill: Notify,
    pub(crate) reqres: ReqresState,
    /// Channels the peer announced.
    pub(crate) peer_subs: Mutex<HashSet<ChannelId>>,
}

pub(crate) type ConnHandle = Arc<ConnInner>;

impl ConnInner {
    /// Ask the writer to send a close message; tear down at once if the
    /// queue is full.
    pub(crate) fn close(&self) {
        if self.tx.try_send(Outbound::Close).is_err() {
            self.kill();
        }
    }

    /// Tear the connection down without a close message.
    pub(crate) fn kill(&self) {
        self.kill.notify_one();
    }

    /// Queue a message that must not be lost (subscription changes): a full
    /// queue closes the connection instead.
    pub(crate) fn send_reliable(&self, protocol: u16, body: Vec<u8>) {
        if self
            .tx
            .try_send(Outbound::Message { protocol, body })
            .is_err()
        {
            self.kill();
        }
    }

    /// Queue best-effort data while more than `reserve` slots stay free.
    pub(crate) fn send_lossy(&self, item: Outbound, reserve: usize) -> bool {
        self.tx.capacity() > reserve && self.tx.try_send(item).is_ok()
    }

    /// Whether the peer announced `channel`.
    pub(crate) fn subscribed(&self, channel: &ChannelId) -> bool {
        lock(&self.peer_subs).contains(channel)
    }
}

/// Connection limits that the conn tasks need.
#[derive(Clone, Copy)]
pub(crate) struct ConnLimits {
    pub(crate) keepalive: Duration,
    pub(crate) idle_timeout: Duration,
    pub(crate) inbound_queue: usize,
    pub(crate) outbound_queue: usize,
    pub(crate) max_inbound_requests: usize,
    pub(crate) max_outbound_requests: usize,
}

/// The owned halves and queue ends, consumed by [`spawn_io`].
pub(crate) struct ConnIo {
    reader: RecordReader<BoxRead>,
    writer: RecordWriter<BoxWrite>,
    rx: mpsc::Receiver<Outbound>,
    limits: ConnLimits,
}

/// Receivers of the per-protocol inbound queues.
pub(crate) struct Inbound {
    pub(crate) reqres: mpsc::Receiver<Vec<u8>>,
    pub(crate) channel: mpsc::Receiver<Vec<u8>>,
    pub(crate) peers: mpsc::Receiver<Vec<u8>>,
    pub(crate) relay: mpsc::Receiver<Vec<u8>>,
}

/// Wrap an authenticated connection.
pub(crate) fn new(
    conn: Connection,
    id: u64,
    outbound: bool,
    limits: ConnLimits,
) -> (ConnHandle, ConnIo) {
    let peer = conn.peer();
    let peer_key: Arc<[u8]> = conn.peer_key().into();
    let remote = conn.remote_addr();
    let relay = conn.relay();
    let (reader, writer) = conn.into_split();
    let (tx, rx) = mpsc::channel(limits.outbound_queue);
    let handle = Arc::new(ConnInner {
        id,
        peer,
        peer_key,
        remote,
        relay,
        outbound,
        active: AtomicBool::new(false),
        tx,
        kill: Notify::new(),
        reqres: ReqresState::new(limits.max_inbound_requests, limits.max_outbound_requests),
        peer_subs: Mutex::new(HashSet::new()),
    });
    let io = ConnIo {
        reader,
        writer,
        rx,
        limits,
    };
    (handle, io)
}

/// Spawn the reader and writer into `set` and return the inbound queues.
pub(crate) fn spawn_io(set: &mut JoinSet<Result<(), Error>>, io: ConnIo, local: NodeId) -> Inbound {
    let (reqres_tx, reqres) = mpsc::channel(io.limits.inbound_queue);
    let (channel_tx, channel) = mpsc::channel(io.limits.inbound_queue);
    let (peers_tx, peers) = mpsc::channel(io.limits.inbound_queue);
    let (relay_tx, relay) = mpsc::channel(io.limits.inbound_queue);
    let routes = Routes {
        reqres: reqres_tx,
        channel: channel_tx,
        peers: peers_tx,
        relay: relay_tx,
    };
    set.spawn(read_loop(io.reader, io.limits.idle_timeout, routes));
    set.spawn(write_loop(io.writer, io.rx, local, io.limits.keepalive));
    Inbound {
        reqres,
        channel,
        peers,
        relay,
    }
}

/// Wait until any task of the group ends or the connection is killed, then
/// abort the rest.
pub(crate) async fn supervise(mut set: JoinSet<Result<(), Error>>, handle: &ConnInner) {
    tokio::select! {
        _ = set.join_next() => {}
        _ = handle.kill.notified() => {}
    }
    set.shutdown().await;
}

struct Routes {
    reqres: mpsc::Sender<Vec<u8>>,
    channel: mpsc::Sender<Vec<u8>>,
    peers: mpsc::Sender<Vec<u8>>,
    relay: mpsc::Sender<Vec<u8>>,
}

async fn read_loop(
    mut reader: RecordReader<BoxRead>,
    idle: Duration,
    routes: Routes,
) -> Result<(), Error> {
    loop {
        let (protocol, body) = tokio::time::timeout(idle, reader.recv())
            .await
            .map_err(|_| Error::Timeout("idle connection"))??;
        let queue = match protocol {
            PROTO_CONTROL => match body.as_slice() {
                [CTRL_KEEPALIVE] => continue,
                [CTRL_CLOSE] => return Ok(()),
                _ => return Err(Error::Protocol("unknown control message")),
            },
            PROTO_REQRES => &routes.reqres,
            PROTO_CHANNEL => &routes.channel,
            PROTO_PEERS => &routes.peers,
            PROTO_RELAY => &routes.relay,
            _ => return Err(Error::Protocol("unknown protocol number")),
        };
        queue.send(body).await.map_err(|_| Error::Closed)?;
    }
}

async fn write_loop(
    mut writer: RecordWriter<BoxWrite>,
    mut rx: mpsc::Receiver<Outbound>,
    local: NodeId,
    keepalive: Duration,
) -> Result<(), Error> {
    let mut sent_keys = FifoMap::new(SENDER_KEYS_PER_CONN);
    loop {
        let item = tokio::select! {
            item = rx.recv() => item,
            _ = tokio::time::sleep(keepalive) => {
                writer.send(PROTO_CONTROL, &[CTRL_KEEPALIVE]).await?;
                continue;
            }
        };
        match item {
            None => return Ok(()),
            Some(Outbound::Close) => {
                let _ = writer.send(PROTO_CONTROL, &[CTRL_CLOSE]).await;
                let _ = writer.shutdown().await;
                return Ok(());
            }
            Some(Outbound::Message { protocol, body }) => writer.send(protocol, &body).await?,
            Some(Outbound::Envelope { msg, sender, key }) => {
                // The peer knows our key from the handshake.
                if sender != local && sent_keys.insert_new(sender, ()) {
                    writer
                        .send(PROTO_CHANNEL, &sender_key_message(&key))
                        .await?;
                }
                writer.send(PROTO_CHANNEL, &msg).await?;
            }
        }
    }
}
