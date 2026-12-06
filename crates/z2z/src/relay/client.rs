//! Relay client: reservations, outbound circuits and inbound circuits.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::{mpsc, oneshot};

use super::stream::RelayStream;
use super::{code_error, send, Msg, RelayConfig, RELAY_ID_BIT};
use crate::addr::Addr;
use crate::conn::ConnHandle;
use crate::error::Error;
use crate::handshake::{initiate_untimed, respond_untimed, with_deadline};
use crate::identity::NodeId;
use crate::limits::lock;
use crate::node::{admit_conn, dial_direct, Shared};
use crate::tcp::Connection;

/// Key of a circuit: the relay connection's id and the circuit id.
type Key = (u64, u64);

/// Client-side relay state.
pub(crate) struct ClientState {
    max_circuits: usize,
    max_pending_inbound: usize,
    buffer: usize,
    circuits: Mutex<HashMap<Key, mpsc::Sender<Vec<u8>>>>,
    connects: Mutex<HashMap<Key, oneshot::Sender<Result<(), u8>>>>,
    reserves: Mutex<HashMap<u64, oneshot::Sender<Result<u32, u8>>>>,
    /// Relay node id → this node's relayed address through it.
    reservations: Mutex<HashMap<NodeId, (u64, Addr)>>,
    pending_inbound: AtomicUsize,
    next_id: AtomicU64,
}

impl ClientState {
    pub(crate) fn new(cfg: &RelayConfig) -> Self {
        Self {
            max_circuits: cfg.max_circuits,
            max_pending_inbound: cfg.max_pending_inbound,
            buffer: cfg.circuit_buffer,
            circuits: Mutex::new(HashMap::new()),
            connects: Mutex::new(HashMap::new()),
            reserves: Mutex::new(HashMap::new()),
            reservations: Mutex::new(HashMap::new()),
            pending_inbound: AtomicUsize::new(0),
            next_id: AtomicU64::new(1),
        }
    }

    /// This node's relayed addresses (one per live reservation).
    pub(crate) fn relayed_addrs(&self) -> Vec<Addr> {
        lock(&self.reservations)
            .values()
            .map(|(_, a)| a.clone())
            .collect()
    }

    pub(crate) fn remove_circuit(&self, conn: u64, circuit: u64) {
        lock(&self.circuits).remove(&(conn, circuit));
    }

    /// Register a circuit; `None` when at the limit or the id is taken.
    fn open(&self, key: Key) -> Option<mpsc::Receiver<Vec<u8>>> {
        let mut c = lock(&self.circuits);
        if c.len() >= self.max_circuits || c.contains_key(&key) {
            return None;
        }
        let (tx, rx) = mpsc::channel(self.buffer);
        c.insert(key, tx);
        Some(rx)
    }

    /// Forget everything tied to a closed connection. Returns whether a
    /// reservation was lost.
    pub(crate) fn conn_closed(&self, handle: &ConnHandle) -> bool {
        let id = handle.id;
        lock(&self.circuits).retain(|k, _| k.0 != id);
        lock(&self.connects).retain(|k, _| k.0 != id);
        lock(&self.reserves).remove(&id);
        let mut r = lock(&self.reservations);
        let before = r.len();
        r.retain(|_, (conn, _)| *conn != id);
        r.len() != before
    }
}

/// Handle a relay → client message.
pub(crate) async fn handle(
    shared: &Arc<Shared>,
    conn: &ConnHandle,
    msg: Msg<'_>,
) -> Result<(), Error> {
    let client = &shared.relay.client;
    match msg {
        Msg::ReserveOk { ttl_secs } => reply_reserve(client, conn.id, Ok(ttl_secs)),
        Msg::ReserveErr { code } => reply_reserve(client, conn.id, Err(code)),
        Msg::ConnectOk { circuit } => reply_connect(client, (conn.id, circuit), Ok(())),
        Msg::ConnectErr { circuit, code } => {
            client.remove_circuit(conn.id, circuit);
            reply_connect(client, (conn.id, circuit), Err(code));
        }
        Msg::DataFromRelay { circuit, bytes } => {
            let tx = lock(&client.circuits).get(&(conn.id, circuit)).cloned();
            if let Some(tx) = tx {
                if tx.send(bytes.to_vec()).await.is_err() {
                    client.remove_circuit(conn.id, circuit);
                }
            }
        }
        Msg::CloseFromRelay { circuit } => {
            client.remove_circuit(conn.id, circuit);
            reply_connect(client, (conn.id, circuit), Err(0));
        }
        Msg::Incoming { circuit, source } => incoming(shared, conn, circuit, source).await?,
        // Server-bound kinds are routed elsewhere.
        _ => {}
    }
    Ok(())
}

fn reply_reserve(client: &ClientState, conn: u64, r: Result<u32, u8>) {
    if let Some(tx) = lock(&client.reserves).remove(&conn) {
        let _ = tx.send(r);
    }
}

fn reply_connect(client: &ClientState, key: Key, r: Result<(), u8>) {
    if let Some(tx) = lock(&client.connects).remove(&key) {
        let _ = tx.send(r);
    }
}

/// Decrements the pending-inbound count on drop.
struct PendingGuard(Arc<Shared>);

impl Drop for PendingGuard {
    fn drop(&mut self) {
        self.0
            .relay
            .client
            .pending_inbound
            .fetch_sub(1, Ordering::SeqCst);
    }
}

async fn incoming(
    shared: &Arc<Shared>,
    conn: &ConnHandle,
    circuit: u64,
    source: NodeId,
) -> Result<(), Error> {
    let client = &shared.relay.client;
    let reserved = lock(&client.reservations)
        .get(&conn.peer)
        .is_some_and(|(id, _)| *id == conn.id);
    let mut rx = None;
    if reserved && circuit & RELAY_ID_BIT != 0 {
        if client.pending_inbound.fetch_add(1, Ordering::SeqCst) < client.max_pending_inbound {
            rx = client.open((conn.id, circuit));
        }
        if rx.is_none() {
            client.pending_inbound.fetch_sub(1, Ordering::SeqCst);
        }
    }
    let Some(rx) = rx else {
        return send(conn, Msg::CloseToRelay { circuit }).await;
    };
    let guard = PendingGuard(Arc::clone(shared));
    let mut stream = RelayStream::new(Arc::clone(conn), circuit, rx, Arc::clone(client));
    let (shared, relay, remote) = (Arc::clone(shared), conn.peer, conn.remote);
    tokio::spawn(async move {
        let cfg = &shared.config.tcp;
        let attempt = respond_untimed(&mut stream, shared.signer.as_ref());
        let Ok(session) = with_deadline(cfg.handshake_timeout, attempt).await else {
            return;
        };
        // The relay named the source; the handshake proved who it is.
        if session.peer() != source {
            return;
        }
        drop(guard);
        let (r, w) = tokio::io::split(stream);
        let c = Connection::from_parts(
            session,
            Box::new(r),
            Box::new(w),
            remote,
            cfg.rekey,
            Some(relay),
        );
        let _ = admit_conn(&shared, c, false);
    });
    Ok(())
}

/// Connect to the relay of a direct address, dialing it if needed.
async fn relay_conn(shared: &Arc<Shared>, relay_addr: &Addr) -> Result<ConnHandle, Error> {
    let relay = relay_addr.node();
    if let Some(c) = shared.conn(&relay) {
        return Ok(c);
    }
    dial_direct(shared, relay_addr).await?;
    shared.conn(&relay).ok_or(Error::NotConnected(relay))
}

/// Reserve a slot on the relay at `relay_addr` (a direct address) and
/// return this node's relayed address through it.
pub(crate) async fn reserve(shared: &Arc<Shared>, relay_addr: &Addr) -> Result<Addr, Error> {
    let Addr::Direct { node, host, port } = relay_addr else {
        return Err(Error::Unsupported("reserve needs a direct relay address"));
    };
    let conn = relay_conn(shared, relay_addr).await?;
    let client = &shared.relay.client;
    let (tx, rx) = oneshot::channel();
    if lock(&client.reserves).insert(conn.id, tx).is_some() {
        return Err(Error::Limit("a reservation on this relay is in progress"));
    }
    send(&conn, Msg::Reserve).await?;
    let answer = tokio::time::timeout(shared.config.request_timeout, rx).await;
    lock(&client.reserves).remove(&conn.id);
    match answer {
        Err(_) => return Err(Error::Timeout("relay reservation")),
        Ok(Err(_)) => return Err(Error::Closed),
        Ok(Ok(Err(code))) => return Err(code_error(code, *node)),
        Ok(Ok(Ok(_ttl))) => {}
    }
    let addr = Addr::Relayed {
        target: shared.local,
        relay: *node,
        host: host.clone(),
        port: *port,
    };
    lock(&client.reservations).insert(*node, (conn.id, addr.clone()));
    crate::peers::refresh_own(shared)?;
    Ok(addr)
}

/// Dial `target` through the relay of a relayed address, run the handshake
/// end to end over the circuit and admit the connection.
pub(crate) async fn dial_relayed(shared: &Arc<Shared>, addr: &Addr) -> Result<NodeId, Error> {
    let Addr::Relayed {
        target,
        relay,
        host,
        port,
    } = addr
    else {
        return Err(Error::Unsupported("not a relayed address"));
    };
    if relay == target || *relay == shared.local {
        return Err(Error::Config("bad relayed address"));
    }
    let relay_addr = Addr::Direct {
        node: *relay,
        host: host.clone(),
        port: *port,
    };
    let conn = relay_conn(shared, &relay_addr).await?;
    let client = &shared.relay.client;
    let circuit = client.next_id.fetch_add(1, Ordering::Relaxed) & !RELAY_ID_BIT;
    let key = (conn.id, circuit);
    let rx = client.open(key).ok_or(Error::Limit("relayed circuits"))?;
    let mut stream = RelayStream::new(Arc::clone(&conn), circuit, rx, Arc::clone(client));
    let (tx, answer) = oneshot::channel();
    lock(&client.connects).insert(key, tx);
    let deadline = shared.config.tcp.handshake_timeout;
    let target = *target;
    let attempt = async {
        send(&conn, Msg::Connect { circuit, target }).await?;
        match answer.await {
            Ok(Ok(())) => {}
            Ok(Err(code)) => return Err(code_error(code, target)),
            Err(_) => return Err(Error::Closed),
        }
        initiate_untimed(&mut stream, shared.signer.as_ref(), target).await
    };
    let res = with_deadline(deadline, attempt).await;
    lock(&client.connects).remove(&key);
    let session = res?;
    let (r, w) = tokio::io::split(stream);
    let c = Connection::from_parts(
        session,
        Box::new(r),
        Box::new(w),
        conn.remote,
        shared.config.tcp.rekey,
        Some(*relay),
    );
    admit_conn(shared, c, true)?;
    Ok(target)
}
