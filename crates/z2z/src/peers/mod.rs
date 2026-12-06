//! Signed peer records, peer exchange (protocol `0x0003`), the bounded peer
//! store with dial backoff, and address filtering.
//!
//! Exchange messages (first byte is the kind):
//! - `0x01` request: exactly one byte.
//! - `0x02` records: `count u8 (1..=33)`, then `count × { len u16, record }`.
//!   The first record is the sender's own (its node id and key must match
//!   the connection's); up to [`MAX_EXCHANGE_RECORDS`] known records follow.
//!
//! Each node sends a records message when a connection is set up and in
//! answer to a request. Inbound exchange messages are rate limited per
//! connection (excess ones are dropped); any invalid record closes the
//! connection.

pub mod filter;
pub mod record;
pub mod store;
#[cfg(test)]
mod tests;

use std::sync::Arc;

use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::addr::{Addr, Host};
use crate::conn::{ConnHandle, Outbound};
use crate::error::Error;
use crate::identity::NodeId;
use crate::limits::{lock, RateLimit, TokenBucket};
use crate::node::{dial_addr, Shared};
use crate::PROTO_PEERS;
use record::{PeerRecord, Reader, MAX_RECORD_ADDRS};

/// Known records sent per exchange besides the sender's own.
pub const MAX_EXCHANGE_RECORDS: usize = 32;
const KIND_REQUEST: u8 = 0x01;
const KIND_RECORDS: u8 = 0x02;
/// Inbound exchange messages per connection.
const EXCHANGE_RATE: RateLimit = RateLimit {
    burst: 4,
    per_sec: 1,
};
/// Concurrent automatic dials.
const MAX_PARALLEL_DIALS: usize = 8;

/// The request message.
pub(crate) fn request_message() -> Vec<u8> {
    vec![KIND_REQUEST]
}

/// Own record plus up to [`MAX_EXCHANGE_RECORDS`] known ones, skipping
/// the receiver's own record.
pub(crate) fn records_message(shared: &Shared, to: &NodeId) -> Vec<u8> {
    let own = lock(&shared.own).clone();
    let known: Vec<PeerRecord> = lock(&shared.store)
        .newest(MAX_EXCHANGE_RECORDS + 1)
        .into_iter()
        .filter(|r| r.node_id() != *to)
        .take(MAX_EXCHANGE_RECORDS)
        .collect();
    records_message_from(&own, &known)
}

/// Encode a records message: `own` first, then `known`.
pub(crate) fn records_message_from(own: &PeerRecord, known: &[PeerRecord]) -> Vec<u8> {
    let mut out = vec![KIND_RECORDS, 0];
    let mut count = 0u8;
    for r in std::iter::once(own).chain(known.iter()) {
        let enc = r.encode();
        let Ok(len) = u16::try_from(enc.len()) else {
            continue;
        };
        if count == u8::MAX {
            break;
        }
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&enc);
        count += 1;
    }
    out[1] = count;
    out
}

/// Parse a records message from `peer` (whose key is `peer_key`).
pub(crate) fn parse_records(
    body: &[u8],
    peer: NodeId,
    peer_key: &[u8],
) -> Result<Vec<PeerRecord>, Error> {
    let mut r = Reader(body);
    if r.take(1)? != [KIND_RECORDS] {
        return Err(Error::Protocol("not a records message"));
    }
    let count = usize::from(r.take(1)?[0]);
    if count == 0 || count > MAX_EXCHANGE_RECORDS + 1 {
        return Err(Error::Protocol("bad record count"));
    }
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let len = r.take(2)?;
        let len = usize::from(u16::from_be_bytes([len[0], len[1]]));
        let rec = PeerRecord::decode(r.take(len)?)?;
        if i == 0 && (rec.node_id() != peer || rec.key() != peer_key) {
            return Err(Error::Protocol("first record is not the sender's own"));
        }
        if i > 0 && rec.node_id() == peer {
            return Err(Error::Protocol("sender's record repeated"));
        }
        out.push(rec);
    }
    if !r.0.is_empty() {
        return Err(Error::Protocol("trailing bytes after records"));
    }
    Ok(out)
}

/// Called once a connection is announced: send our records.
pub(crate) fn on_connected(shared: &Shared, handle: &ConnHandle) {
    lock(&shared.store).dial_succeeded(&handle.peer);
    let msg = records_message(shared, &handle.peer);
    let _ = handle.send_lossy(
        Outbound::Message {
            protocol: PROTO_PEERS,
            body: msg,
        },
        shared.lossy_reserve(),
    );
}

/// Serve inbound exchange messages of one connection.
pub(crate) async fn serve(
    shared: Arc<Shared>,
    handle: ConnHandle,
    mut rx: mpsc::Receiver<Vec<u8>>,
) -> Result<(), Error> {
    let mut bucket = TokenBucket::new(EXCHANGE_RATE, Instant::now());
    while let Some(body) = rx.recv().await {
        if !bucket.take(Instant::now()) {
            continue;
        }
        match body.first() {
            Some(&KIND_REQUEST) if body.len() == 1 => {
                let msg = records_message(&shared, &handle.peer);
                handle
                    .tx
                    .send(Outbound::Message {
                        protocol: PROTO_PEERS,
                        body: msg,
                    })
                    .await
                    .map_err(|_| Error::Closed)?;
            }
            Some(&KIND_RECORDS) => {
                let records = parse_records(&body, handle.peer, &handle.peer_key)?;
                let mut store = lock(&shared.store);
                for rec in records {
                    if rec.node_id() != shared.local {
                        store.insert(rec);
                    }
                }
            }
            _ => return Err(Error::Protocol("unknown peer exchange message")),
        }
    }
    Ok(())
}

/// The direct addresses this node advertises.
pub(crate) fn advertised(
    shared_cfg: &crate::NodeConfig,
    local: NodeId,
    bound: &[Addr],
) -> Vec<Addr> {
    let from_cfg = shared_cfg.peers.advertise.iter().map(|s| Addr::Direct {
        node: local,
        host: Host::Ip(s.ip()),
        port: s.port(),
    });
    let list: Vec<Addr> = if shared_cfg.peers.advertise.is_empty() {
        bound.to_vec()
    } else {
        from_cfg.collect()
    };
    // Own addresses are advertised as configured (private ones included).
    filter::filter_addrs(&list, true, MAX_RECORD_ADDRS)
}

/// Re-sign this node's record with the advertised and relayed addresses.
pub(crate) fn refresh_own(shared: &Shared) -> Result<(), Error> {
    let mut addrs = shared.advertised.clone();
    for a in shared.relay.client.relayed_addrs() {
        if addrs.len() < MAX_RECORD_ADDRS && !addrs.contains(&a) {
            addrs.push(a);
        }
    }
    let prev = lock(&shared.own).seq();
    let seq = shared.config.clock.now_ms().max(prev.saturating_add(1));
    let rec = PeerRecord::sign(shared.signer.as_ref(), addrs, seq)?;
    let mut own = lock(&shared.own);
    if rec.seq() > own.seq() {
        *own = rec;
    }
    Ok(())
}

/// Keep up to `target_peers` connections by dialing bootstrap addresses and
/// stored records that are not in backoff.
pub(crate) async fn maintain(shared: Arc<Shared>) {
    let cfg = shared.config.peers.clone();
    if cfg.target_peers == 0 {
        return;
    }
    loop {
        tokio::time::sleep(cfg.maintain_interval).await;
        let connected = shared.peer_count();
        if connected >= cfg.target_peers {
            continue;
        }
        let need = (cfg.target_peers - connected).min(MAX_PARALLEL_DIALS);
        let mut set = JoinSet::new();
        for (node, addrs) in candidates(&shared, need) {
            let shared = Arc::clone(&shared);
            set.spawn(async move {
                for a in &addrs {
                    if dial_addr(&shared, a).await.is_ok() {
                        lock(&shared.store).dial_succeeded(&node);
                        return;
                    }
                }
                lock(&shared.store).dial_failed(node, Instant::now());
            });
        }
        while set.join_next().await.is_some() {}
    }
}

/// Up to `n` `(node, addresses)` to dial: bootstrap first, then the store.
fn candidates(shared: &Shared, n: usize) -> Vec<(NodeId, Vec<Addr>)> {
    let cfg = &shared.config.peers;
    let now = Instant::now();
    let mut out: Vec<(NodeId, Vec<Addr>)> = Vec::new();
    let skip = |node: &NodeId, out: &[(NodeId, Vec<Addr>)]| {
        *node == shared.local
            || shared.conn(node).is_some()
            || shared.is_banned(node, None)
            || out.iter().any(|(o, _)| o == node)
    };
    let store = lock(&shared.store);
    for a in &cfg.bootstrap {
        if out.len() >= n {
            return out;
        }
        let node = a.node();
        if !skip(&node, &out) && store.can_dial(&node, now) {
            out.push((node, vec![a.clone()]));
        }
    }
    for r in store.records() {
        if out.len() >= n {
            break;
        }
        let node = r.node_id();
        if skip(&node, &out) || !store.can_dial(&node, now) {
            continue;
        }
        let addrs = filter::filter_addrs(r.addrs(), cfg.allow_private_addrs, MAX_RECORD_ADDRS);
        if !addrs.is_empty() {
            out.push((node, addrs));
        }
    }
    out
}
