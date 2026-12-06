//! The bounded peer store and dial backoff.

use std::collections::HashMap;
use std::time::Duration;

use tokio::time::Instant;

use super::record::PeerRecord;
use crate::identity::NodeId;

/// Records kept by default.
pub const MAX_PEER_RECORDS: usize = 1024;
/// First dial backoff.
pub const BACKOFF_BASE: Duration = Duration::from_secs(1);
/// Longest dial backoff.
pub const BACKOFF_MAX: Duration = Duration::from_secs(10 * 60);

/// Exponential backoff: `base * 2^(failures - 1)`, capped at `max`.
#[derive(Clone, Copy, Debug)]
pub struct Backoff {
    /// Delay after the first failure.
    pub base: Duration,
    /// Cap.
    pub max: Duration,
}

impl Default for Backoff {
    fn default() -> Self {
        Self {
            base: BACKOFF_BASE,
            max: BACKOFF_MAX,
        }
    }
}

impl Backoff {
    /// The delay after `failures` consecutive failures (zero for none).
    pub fn delay(&self, failures: u32) -> Duration {
        if failures == 0 {
            return Duration::ZERO;
        }
        let shift = (failures - 1).min(30);
        self.base.saturating_mul(1u32 << shift).min(self.max)
    }
}

/// What [`PeerStore::insert`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Inserted {
    /// A new node.
    New,
    /// A higher `seq` replaced the stored record.
    Updated,
    /// The stored record is as new or newer; nothing changed.
    Stale,
}

struct Entry {
    record: PeerRecord,
    /// Insertion or update order; the lowest is evicted first.
    stamp: u64,
}

#[derive(Clone, Copy, Default)]
struct DialState {
    failures: u32,
    next: Option<Instant>,
}

/// Peer records keyed by node id: at most `cap`, newest `seq` wins, the
/// least recently inserted or updated is evicted. Dial backoff state is kept
/// for stored nodes and for bootstrap nodes, bounded the same way.
pub struct PeerStore {
    cap: usize,
    entries: HashMap<NodeId, Entry>,
    dials: HashMap<NodeId, DialState>,
    next_stamp: u64,
    backoff: Backoff,
}

impl PeerStore {
    /// An empty store holding at most `cap` records (at least 1).
    pub fn new(cap: usize, backoff: Backoff) -> Self {
        Self {
            cap: cap.max(1),
            entries: HashMap::new(),
            dials: HashMap::new(),
            next_stamp: 0,
            backoff,
        }
    }

    /// Insert a verified record.
    pub fn insert(&mut self, record: PeerRecord) -> Inserted {
        let id = record.node_id();
        let stamp = self.next_stamp;
        self.next_stamp += 1;
        if let Some(e) = self.entries.get_mut(&id) {
            if record.seq() <= e.record.seq() {
                return Inserted::Stale;
            }
            *e = Entry { record, stamp };
            return Inserted::Updated;
        }
        if self.entries.len() >= self.cap {
            if let Some(old) = self
                .entries
                .iter()
                .min_by_key(|(_, e)| e.stamp)
                .map(|(k, _)| *k)
            {
                self.entries.remove(&old);
                self.dials.remove(&old);
            }
        }
        self.entries.insert(id, Entry { record, stamp });
        Inserted::New
    }

    /// The stored record of `id`.
    pub fn get(&self, id: &NodeId) -> Option<&PeerRecord> {
        self.entries.get(id).map(|e| &e.record)
    }

    /// Stored records.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the store is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Up to `n` records, most recently updated first.
    pub fn newest(&self, n: usize) -> Vec<PeerRecord> {
        let mut v: Vec<&Entry> = self.entries.values().collect();
        v.sort_by_key(|e| std::cmp::Reverse(e.stamp));
        v.into_iter().take(n).map(|e| e.record.clone()).collect()
    }

    /// Every stored record (bounded by the cap).
    pub fn records(&self) -> impl Iterator<Item = &PeerRecord> {
        self.entries.values().map(|e| &e.record)
    }

    /// Whether `id` may be dialed at `now`.
    pub fn can_dial(&self, id: &NodeId, now: Instant) -> bool {
        self.dials
            .get(id)
            .and_then(|d| d.next)
            .is_none_or(|next| now >= next)
    }

    /// Record a failed dial; returns the new delay.
    pub fn dial_failed(&mut self, id: NodeId, now: Instant) -> Duration {
        if !self.dials.contains_key(&id) && self.dials.len() >= self.cap {
            // Bounded: forget the backoff of a node that is not stored.
            let victim = self
                .dials
                .keys()
                .find(|k| !self.entries.contains_key(k))
                .or_else(|| self.dials.keys().next())
                .copied();
            if let Some(v) = victim {
                self.dials.remove(&v);
            }
        }
        let d = self.dials.entry(id).or_default();
        d.failures = d.failures.saturating_add(1);
        let delay = self.backoff.delay(d.failures);
        d.next = Some(now + delay);
        delay
    }

    /// Record a successful connection: the backoff resets.
    pub fn dial_succeeded(&mut self, id: &NodeId) {
        self.dials.remove(id);
    }
}
