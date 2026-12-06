//! Admission of authenticated connections and the per-connection task.
//!
//! One connection per peer. When two connections to the same peer meet
//! (simultaneous dials), both sides keep the one initiated by the lower
//! node id. The application sees one `PeerConnected` / `PeerDisconnected`
//! pair per peer; a replaced connection hands its "announced" state to the
//! one that replaces it. Peer events are queued with a reserved slot and
//! then sent under the peer-table lock, so they stay ordered.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use tokio::task::JoinSet;

use super::{Event, Shared};
use crate::channel::envelope::subscription_message;
use crate::conn::{self, ConnHandle, ConnInner, ConnIo, ConnLimits};
use crate::error::Error;
use crate::identity::NodeId;
use crate::limits::lock;
use crate::tcp::{Connection, Listener};
use crate::{channel, reqres, PROTO_CHANNEL};

/// Accept inbound connections until the listener fails.
pub(super) async fn accept_loop(shared: Arc<Shared>, mut listener: Listener) {
    while let Ok(conn) = listener.accept().await {
        // A refused connection is dropped, which closes it.
        let _ = admit(&shared, conn, false);
    }
}

pub(super) fn outbound_count(shared: &Shared) -> usize {
    lock(&shared.peers).values().filter(|c| c.outbound).count()
}

fn limits(shared: &Shared) -> ConnLimits {
    let c = &shared.config;
    ConnLimits {
        keepalive: c.keepalive,
        idle_timeout: c.idle_timeout,
        inbound_queue: c.inbound_queue,
        outbound_queue: c.outbound_queue,
        max_inbound_requests: c.max_inbound_requests,
        max_outbound_requests: c.max_outbound_requests,
    }
}

/// Register an authenticated connection and spawn its task.
pub(super) fn admit(shared: &Arc<Shared>, conn: Connection, outbound: bool) -> Result<(), Error> {
    let peer = conn.peer();
    if shared.closed.load(Ordering::SeqCst) {
        return Err(Error::Closed);
    }
    if peer == shared.local {
        return Err(Error::Protocol("connected to this node itself"));
    }
    // A relayed connection's address is the relay's: not the peer's IP.
    let ip = conn.relay().is_none().then(|| conn.remote_addr().ip());
    if shared.is_banned(&peer, ip) {
        return Err(Error::Banned(peer));
    }
    let id = shared.next_conn_id.fetch_add(1, Ordering::Relaxed);
    let (handle, io) = conn::new(conn, id, outbound, limits(shared));
    register(shared, &handle)?;
    tokio::spawn(run(Arc::clone(shared), handle, io));
    Ok(())
}

/// Who initiated `c`.
fn initiator(local: NodeId, c: &ConnInner) -> NodeId {
    if c.outbound {
        local
    } else {
        c.peer
    }
}

fn register(shared: &Shared, handle: &ConnHandle) -> Result<(), Error> {
    let subs = lock(&shared.channels.subs);
    let mut peers = lock(&shared.peers);
    let local = shared.local;
    if let Some(old) = peers.get(&handle.peer) {
        let preferred = local.min(handle.peer);
        let keep_new = initiator(local, handle) == preferred && initiator(local, old) != preferred;
        if !keep_new {
            return Err(Error::Limit("already connected to this peer"));
        }
        if old.active.swap(false, Ordering::SeqCst) {
            handle.active.store(true, Ordering::SeqCst);
        }
        old.close();
    } else {
        let (count, max) = if handle.outbound {
            (
                peers.values().filter(|c| c.outbound).count(),
                shared.config.max_outbound,
            )
        } else {
            (
                peers.values().filter(|c| !c.outbound).count(),
                shared.config.max_inbound,
            )
        };
        if count >= max {
            return Err(Error::Limit(if handle.outbound {
                "outbound connections"
            } else {
                "inbound connections"
            }));
        }
    }
    peers.insert(handle.peer, Arc::clone(handle));
    // The fresh queue has room: this is its first message.
    if !subs.is_empty() {
        handle.send_reliable(PROTO_CHANNEL, subscription_message(true, subs.keys()));
    }
    Ok(())
}

/// Emit `PeerConnected` unless this connection inherited it or was
/// replaced. Returns whether the connection is still registered.
async fn announce_connected(shared: &Shared, handle: &ConnHandle) -> bool {
    let Ok(permit) = shared.events.reserve().await else {
        return false;
    };
    let peers = lock(&shared.peers);
    if !peers.get(&handle.peer).is_some_and(|c| c.id == handle.id) {
        return false;
    }
    if !handle.active.swap(true, Ordering::SeqCst) {
        permit.send(Event::PeerConnected {
            peer: handle.peer,
            addr: handle.remote,
        });
    }
    true
}

/// Unregister and emit `PeerDisconnected` if this connection owes it.
async fn announce_disconnected(shared: &Shared, handle: &ConnHandle) {
    let permit = shared.events.reserve().await.ok();
    let mut peers = lock(&shared.peers);
    if peers.get(&handle.peer).is_some_and(|c| c.id == handle.id) {
        peers.remove(&handle.peer);
    }
    if handle.active.swap(false, Ordering::SeqCst) {
        if let Some(permit) = permit {
            permit.send(Event::PeerDisconnected { peer: handle.peer });
        }
    }
}

async fn run(shared: Arc<Shared>, handle: ConnHandle, io: ConnIo) {
    if announce_connected(&shared, &handle).await {
        let mut set = JoinSet::new();
        let inbound = conn::spawn_io(&mut set, io, shared.local);
        set.spawn(reqres::serve(
            Arc::clone(&shared),
            Arc::clone(&handle),
            inbound.reqres,
        ));
        set.spawn(channel::serve(
            Arc::clone(&shared),
            Arc::clone(&handle),
            inbound.channel,
        ));
        set.spawn(crate::peers::serve(
            Arc::clone(&shared),
            Arc::clone(&handle),
            inbound.peers,
        ));
        set.spawn(crate::relay::serve(
            Arc::clone(&shared),
            Arc::clone(&handle),
            inbound.relay,
        ));
        crate::peers::on_connected(&shared, &handle);
        conn::supervise(set, &handle).await;
    }
    handle.reqres.fail_all();
    crate::relay::on_conn_closed(&shared, &handle);
    announce_disconnected(&shared, &handle).await;
}
