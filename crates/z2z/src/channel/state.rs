//! Node-wide channel state: local subscriptions, the duplicate cache and
//! per-sender budgets. All bounded.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::Duration;

use tokio::time::Instant;

use super::{Channel, ChannelId};
use crate::identity::NodeId;
use crate::limits::{lock, RateLimit, TokenBucket};
use crate::node::ChannelConfig;

/// Result of recording a message id.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Seen {
    /// First sighting; recorded.
    New,
    /// Already recorded within the TTL.
    Duplicate,
    /// The cache is full of live entries; the message must be dropped
    /// (failing closed keeps replays out).
    Full,
}

/// Message ids seen within `ttl`, at most `cap` of them.
pub(crate) struct DupCache {
    seen: HashMap<[u8; 32], Instant>,
    order: VecDeque<([u8; 32], Instant)>,
    ttl: Duration,
    cap: usize,
}

impl DupCache {
    pub(crate) fn new(ttl: Duration, cap: usize) -> Self {
        Self {
            seen: HashMap::new(),
            order: VecDeque::new(),
            ttl,
            cap,
        }
    }

    fn prune(&mut self, now: Instant) {
        while let Some((id, at)) = self.order.front().copied() {
            if now.saturating_duration_since(at) < self.ttl {
                break;
            }
            self.order.pop_front();
            self.seen.remove(&id);
        }
    }

    pub(crate) fn contains(&mut self, id: &[u8; 32], now: Instant) -> bool {
        self.prune(now);
        self.seen.contains_key(id)
    }

    pub(crate) fn insert(&mut self, id: [u8; 32], now: Instant) -> Seen {
        self.prune(now);
        if self.seen.contains_key(&id) {
            return Seen::Duplicate;
        }
        if self.seen.len() >= self.cap {
            return Seen::Full;
        }
        self.seen.insert(id, now);
        self.order.push_back((id, now));
        Seen::New
    }
}

/// One token bucket per sender, at most `cap` senders. When full, idle
/// (fully refilled) buckets are dropped; if none are, new senders wait.
pub(crate) struct SenderBudgets {
    buckets: HashMap<NodeId, TokenBucket>,
    limit: RateLimit,
    cap: usize,
}

impl SenderBudgets {
    pub(crate) fn new(limit: RateLimit, cap: usize) -> Self {
        Self {
            buckets: HashMap::new(),
            limit,
            cap,
        }
    }

    pub(crate) fn take(&mut self, sender: NodeId, now: Instant) -> bool {
        if !self.buckets.contains_key(&sender) && self.buckets.len() >= self.cap {
            self.buckets.retain(|_, b| !b.is_full(now));
            if self.buckets.len() >= self.cap {
                return false;
            }
        }
        let limit = self.limit;
        self.buckets
            .entry(sender)
            .or_insert_with(|| TokenBucket::new(limit, now))
            .take(now)
    }
}

/// Node-wide channel state. Lock order: `subs` before the peer table.
pub(crate) struct ChannelState {
    pub(crate) subs: Mutex<HashMap<ChannelId, Channel>>,
    pub(crate) dups: Mutex<DupCache>,
    pub(crate) senders: Mutex<SenderBudgets>,
}

impl ChannelState {
    pub(crate) fn new(c: &ChannelConfig) -> Self {
        Self {
            subs: Mutex::new(HashMap::new()),
            dups: Mutex::new(DupCache::new(c.duplicate_ttl, c.duplicate_capacity)),
            senders: Mutex::new(SenderBudgets::new(c.sender_budget, c.max_senders)),
        }
    }

    pub(crate) fn subscribed(&self, id: &ChannelId) -> Option<Channel> {
        lock(&self.subs).get(id).cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: Duration = Duration::from_secs(1);

    #[test]
    fn dup_cache_expires_and_fails_closed() {
        let t0 = Instant::now();
        let mut d = DupCache::new(600 * S, 2);
        assert_eq!(d.insert([1; 32], t0), Seen::New);
        assert_eq!(d.insert([1; 32], t0 + S), Seen::Duplicate);
        assert!(d.contains(&[1; 32], t0 + 599 * S));
        assert_eq!(d.insert([2; 32], t0 + S), Seen::New);
        assert_eq!(d.insert([3; 32], t0 + 2 * S), Seen::Full);
        assert!(!d.contains(&[1; 32], t0 + 600 * S), "expired");
        assert_eq!(d.insert([3; 32], t0 + 600 * S), Seen::New);
        assert!(d.seen.len() <= 2 && d.order.len() <= 2);
    }

    #[test]
    fn sender_budgets_are_bounded() {
        let t0 = Instant::now();
        let limit = RateLimit {
            burst: 1,
            per_sec: 1,
        };
        let mut b = SenderBudgets::new(limit, 1);
        let (a, c) = (NodeId::from_bytes([1; 32]), NodeId::from_bytes([2; 32]));
        assert!(b.take(a, t0));
        assert!(!b.take(a, t0), "over budget");
        assert!(!b.take(c, t0), "table full of a busy sender");
        assert!(b.take(c, t0 + 2 * S), "idle bucket evicted");
        assert_eq!(b.buckets.len(), 1);
    }
}
