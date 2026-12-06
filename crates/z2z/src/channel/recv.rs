//! Receive path of the channel protocol.
//!
//! Envelope checks, in the spec's order; a failure drops the message and,
//! except for duplicates, adds a strike to the delivering peer:
//! 1. size, known channel, mode, duplicate (dropped without a strike, since
//!    honest forwarding produces duplicates) and freshness;
//! 2. per-connection budget;
//! 3. sender signature, with the peer's handshake key or a key from this
//!    connection's `sender_key` cache (an unknown sender fails);
//! 4. per-sender budget;
//! 5. the caller's policy hook;
//! 6. deliver, and forward the original envelope to at most `fanout`
//!    subscribed peers other than the source and the sender.

use std::collections::HashSet;
use std::sync::Arc;

use tokio::sync::mpsc;
use tokio::time::Instant;

use super::envelope::{
    message_id, parse, verify_envelope, KIND_ENVELOPE, KIND_SENDER_KEY, KIND_SUBSCRIBE,
    KIND_UNSUBSCRIBE,
};
use super::state::Seen;
use super::{ChannelId, ChannelMessageMeta};
use crate::conn::{ConnHandle, Outbound, SENDER_KEYS_PER_CONN};
use crate::error::Error;
use crate::identity::{decode_verifying_key, NodeId};
use crate::limits::{lock, FifoMap, Strikes, TokenBucket};
use crate::node::{Event, Shared};

/// Outcome of one inbound channel message.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    /// Accepted (delivered, or a valid control message).
    Ok,
    /// Dropped without blame.
    Drop,
    /// Dropped; the delivering peer gets a strike.
    Strike(&'static str),
}

/// Per-connection receive state.
struct PeerState {
    keys: FifoMap<NodeId, Arc<[u8]>>,
    budget: TokenBucket,
    strikes: Strikes,
}

/// Serve one connection's channel queue. Returns an error (which tears the
/// connection down) on a protocol violation or once the peer is banned.
pub(crate) async fn serve(
    shared: Arc<Shared>,
    conn: ConnHandle,
    mut rx: mpsc::Receiver<Vec<u8>>,
) -> Result<(), Error> {
    let cfg = &shared.config.channel;
    let mut st = PeerState {
        keys: FifoMap::new(SENDER_KEYS_PER_CONN),
        budget: TokenBucket::new(cfg.conn_budget, Instant::now()),
        strikes: Strikes::new(cfg.strike_threshold, cfg.strike_window),
    };
    while let Some(msg) = rx.recv().await {
        let Some(&kind) = msg.first() else {
            return Err(Error::Protocol("empty channel message"));
        };
        let verdict = match kind {
            KIND_ENVELOPE => on_envelope(&shared, &conn, &mut st, msg),
            KIND_SENDER_KEY => on_sender_key(&mut st, &msg[1..]),
            KIND_SUBSCRIBE | KIND_UNSUBSCRIBE => {
                on_subscription(&shared, &conn, kind == KIND_SUBSCRIBE, &msg[1..])?
            }
            _ => return Err(Error::Protocol("unknown channel message kind")),
        };
        if let Verdict::Strike(_) = verdict {
            if st.strikes.add(Instant::now()) {
                shared.ban(&conn);
                return Err(Error::Banned(conn.peer));
            }
        }
    }
    Ok(())
}

fn on_sender_key(st: &mut PeerState, key: &[u8]) -> Verdict {
    if decode_verifying_key(key).is_err() {
        return Verdict::Strike("malformed sender key");
    }
    let id = NodeId::from_verifying_key(key);
    st.keys.insert_new(id, key.into());
    Verdict::Ok
}

fn on_subscription(
    shared: &Shared,
    conn: &ConnHandle,
    subscribe: bool,
    ids: &[u8],
) -> Result<Verdict, Error> {
    if ids.is_empty() || !ids.len().is_multiple_of(32) {
        return Err(Error::Protocol("malformed subscription message"));
    }
    let max = shared.config.channel.max_subscriptions;
    let mut subs = lock(&conn.peer_subs);
    for chunk in ids.chunks_exact(32) {
        let mut id = [0u8; 32];
        id.copy_from_slice(chunk);
        let id = ChannelId::from_bytes(id);
        if !subscribe {
            subs.remove(&id);
        } else if subs.len() < max || subs.contains(&id) {
            subs.insert(id);
        } else {
            return Err(Error::Limit("peer channel subscriptions"));
        }
    }
    Ok(Verdict::Ok)
}

fn on_envelope(shared: &Shared, conn: &ConnHandle, st: &mut PeerState, msg: Vec<u8>) -> Verdict {
    let cfg = &shared.config.channel;
    let env = match parse(&msg[1..], cfg.max_body) {
        Ok(env) => env,
        Err(why) => return Verdict::Strike(why),
    };
    // 1. Size (parsed above), channel, mode, duplicate and freshness.
    let Some(channel) = shared.channels.subscribed(&env.channel) else {
        return Verdict::Strike("not subscribed to this channel");
    };
    if env.mode != channel.mode() as u8 {
        return Verdict::Strike("channel mode mismatch");
    }
    let id = message_id(env.signed);
    let now = Instant::now();
    if lock(&shared.channels.dups).contains(&id, now) {
        return Verdict::Drop;
    }
    let now_ms = shared.config.clock.now_ms();
    let window = u64::try_from(cfg.freshness.as_millis()).unwrap_or(u64::MAX);
    if now_ms.abs_diff(env.timestamp_ms) > window {
        return Verdict::Strike("stale or future timestamp");
    }
    // 2. Per-connection budget.
    if !st.budget.take(now) {
        return Verdict::Strike("connection channel budget exceeded");
    }
    // 3. Sender signature.
    let key = if env.sender == conn.peer {
        Arc::clone(&conn.peer_key)
    } else if env.sender == shared.local {
        // Our own message coming back without being in the duplicate
        // cache: it was evicted, or it is forged.
        Arc::clone(&shared.local_key)
    } else {
        match st.keys.get(&env.sender) {
            Some(k) => Arc::clone(k),
            None => return Verdict::Strike("unknown sender"),
        }
    };
    if !verify_envelope(&key, &env) {
        return Verdict::Strike("bad channel message signature");
    }
    match lock(&shared.channels.dups).insert(id, now) {
        Seen::New => {}
        Seen::Duplicate | Seen::Full => return Verdict::Drop,
    }
    // 4. Per-sender budget.
    if !lock(&shared.channels.senders).take(env.sender, now) {
        return Verdict::Strike("sender channel budget exceeded");
    }
    // 5. Policy hook.
    let meta = ChannelMessageMeta {
        channel: env.channel,
        mode: channel.mode(),
        sender: env.sender,
        timestamp_ms: env.timestamp_ms,
        via: conn.peer,
    };
    if let Some(policy) = &shared.config.policy {
        if !policy(&meta, env.body) {
            return Verdict::Strike("rejected by policy");
        }
    }
    // 6. Deliver and forward.
    let _ = shared.emit_data(Event::ChannelMessage {
        channel: env.channel,
        sender: env.sender,
        body: env.body.to_vec(),
        via: conn.peer,
    });
    let sender = env.sender;
    forward(shared, meta.channel, sender, conn.peer, key, msg.into());
    Verdict::Ok
}

fn forward(
    shared: &Shared,
    channel: ChannelId,
    sender: NodeId,
    source: NodeId,
    key: Arc<[u8]>,
    msg: Arc<[u8]>,
) {
    let skip: HashSet<NodeId> = [sender, source].into_iter().collect();
    let mut sent = 0;
    for conn in shared.conns() {
        if sent >= shared.config.channel.fanout {
            break;
        }
        if skip.contains(&conn.peer) || !conn.subscribed(&channel) {
            continue;
        }
        let item = Outbound::Envelope {
            msg: Arc::clone(&msg),
            sender,
            key: Arc::clone(&key),
        };
        if conn.send_lossy(item, shared.lossy_reserve()) {
            sent += 1;
        }
    }
}
