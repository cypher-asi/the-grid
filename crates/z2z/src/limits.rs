//! Small bounded structures: token buckets, strike windows, the ban table
//! and a FIFO map. Every one has a hard size limit.

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use tokio::time::Instant;

use crate::identity::NodeId;

/// Lock a mutex, ignoring poisoning (no state here is left half-updated by a
/// panic in a way that matters more than staying available).
pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// A token-bucket rate: up to `burst` events at once, refilled at `per_sec`
/// events per second.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RateLimit {
    /// Bucket size.
    pub burst: u32,
    /// Refill rate per second.
    pub per_sec: u32,
}

impl RateLimit {
    pub(crate) fn is_valid(&self) -> bool {
        self.burst > 0 && self.per_sec > 0
    }
}

/// One token, in the bucket's internal unit (1e-9 token).
const UNIT: u128 = 1_000_000_000;

/// A token bucket with exact integer refill.
#[derive(Debug)]
pub(crate) struct TokenBucket {
    units: u128,
    last: Instant,
    limit: RateLimit,
}

impl TokenBucket {
    pub(crate) fn new(limit: RateLimit, now: Instant) -> Self {
        Self {
            units: u128::from(limit.burst) * UNIT,
            last: now,
            limit,
        }
    }

    fn capacity(&self) -> u128 {
        u128::from(self.limit.burst) * UNIT
    }

    fn refill(&mut self, now: Instant) {
        let nanos = now.saturating_duration_since(self.last).as_nanos();
        let add = nanos.saturating_mul(u128::from(self.limit.per_sec));
        self.units = self.units.saturating_add(add).min(self.capacity());
        self.last = now;
    }

    /// Take one token; `false` means over the rate.
    pub(crate) fn take(&mut self, now: Instant) -> bool {
        self.refill(now);
        if self.units < UNIT {
            return false;
        }
        self.units -= UNIT;
        true
    }

    /// Whether the bucket has fully refilled (the owner has been idle).
    pub(crate) fn is_full(&mut self, now: Instant) -> bool {
        self.refill(now);
        self.units >= self.capacity()
    }
}

/// Strikes within a sliding window. Holds at most `threshold` timestamps.
#[derive(Debug)]
pub(crate) struct Strikes {
    times: VecDeque<Instant>,
    threshold: usize,
    window: Duration,
}

impl Strikes {
    pub(crate) fn new(threshold: usize, window: Duration) -> Self {
        Self {
            times: VecDeque::with_capacity(threshold),
            threshold,
            window,
        }
    }

    /// Add a strike; `true` once `threshold` strikes fall within the window.
    pub(crate) fn add(&mut self, now: Instant) -> bool {
        while let Some(first) = self.times.front() {
            if now.saturating_duration_since(*first) < self.window {
                break;
            }
            self.times.pop_front();
        }
        self.times.push_back(now);
        while self.times.len() > self.threshold {
            self.times.pop_front();
        }
        self.times.len() >= self.threshold
    }
}

/// What a ban applies to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum BanKey {
    /// A node id.
    Node(NodeId),
    /// A remote IP address.
    Ip(IpAddr),
}

/// Temporary bans with a hard size limit. When full, expired bans are
/// pruned first, then the ban closest to expiry is replaced.
#[derive(Debug)]
pub(crate) struct BanTable {
    until: HashMap<BanKey, Instant>,
    cap: usize,
}

impl BanTable {
    pub(crate) fn new(cap: usize) -> Self {
        Self {
            until: HashMap::new(),
            cap,
        }
    }

    pub(crate) fn ban(&mut self, key: BanKey, until: Instant, now: Instant) {
        if !self.until.contains_key(&key) && self.until.len() >= self.cap {
            self.until.retain(|_, t| *t > now);
            if self.until.len() >= self.cap {
                let soonest = self.until.iter().min_by_key(|(_, t)| **t).map(|(k, _)| *k);
                if let Some(k) = soonest {
                    self.until.remove(&k);
                }
            }
        }
        let entry = self.until.entry(key).or_insert(until);
        *entry = (*entry).max(until);
    }

    pub(crate) fn is_banned(&self, key: &BanKey, now: Instant) -> bool {
        self.until.get(key).is_some_and(|t| *t > now)
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.until.len()
    }
}

/// A map that keeps at most `cap` entries and evicts in insertion order.
/// Re-inserting a present key changes nothing (not even its position), so
/// two sides that apply the same sequence of inserts evict the same keys.
#[derive(Debug)]
pub(crate) struct FifoMap<K, V> {
    map: HashMap<K, V>,
    order: VecDeque<K>,
    cap: usize,
}

impl<K: Eq + Hash + Copy, V> FifoMap<K, V> {
    pub(crate) fn new(cap: usize) -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            cap,
        }
    }

    /// Insert if absent; `true` if it was inserted.
    pub(crate) fn insert_new(&mut self, key: K, value: V) -> bool {
        if self.map.contains_key(&key) {
            return false;
        }
        self.map.insert(key, value);
        self.order.push_back(key);
        while self.order.len() > self.cap {
            if let Some(old) = self.order.pop_front() {
                self.map.remove(&old);
            }
        }
        true
    }

    pub(crate) fn get(&self, key: &K) -> Option<&V> {
        self.map.get(key)
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.map.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const S: Duration = Duration::from_secs(1);

    #[test]
    fn token_bucket_bursts_then_refills() {
        let t0 = Instant::now();
        let mut b = TokenBucket::new(
            RateLimit {
                burst: 3,
                per_sec: 2,
            },
            t0,
        );
        assert!((0..3).all(|_| b.take(t0)));
        assert!(!b.take(t0));
        assert!(b.take(t0 + S / 2), "one token after 500 ms at 2/s");
        assert!(!b.take(t0 + S / 2));
        // Many tiny steps still add up exactly.
        let mut t = t0 + S / 2;
        for _ in 0..500 {
            t += Duration::from_millis(1);
            let _ = b.is_full(t);
        }
        assert!(b.take(t));
        assert!(b.is_full(t + 10 * S));
    }

    #[test]
    fn strikes_use_a_sliding_window() {
        let t0 = Instant::now();
        let mut s = Strikes::new(3, 60 * S);
        assert!(!s.add(t0));
        assert!(!s.add(t0 + 30 * S));
        assert!(!s.add(t0 + 61 * S), "first strike expired");
        assert!(s.add(t0 + 62 * S));
        assert!(s.times.len() <= 3);
    }

    #[test]
    fn ban_table_is_bounded_and_expires() {
        let t0 = Instant::now();
        let ip = |n| BanKey::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, n)));
        let mut bans = BanTable::new(2);
        bans.ban(ip(1), t0 + 600 * S, t0);
        bans.ban(ip(2), t0 + 300 * S, t0);
        assert!(bans.is_banned(&ip(1), t0 + 599 * S));
        assert!(!bans.is_banned(&ip(1), t0 + 600 * S));
        bans.ban(ip(3), t0 + 600 * S, t0);
        assert_eq!(bans.len(), 2);
        assert!(!bans.is_banned(&ip(2), t0), "soonest-expiring ban replaced");
        assert!(bans.is_banned(&ip(3), t0));
        bans.ban(ip(4), t0 + 900 * S, t0 + 700 * S);
        assert_eq!(bans.len(), 1, "expired bans pruned first");
    }

    #[tokio::test(start_paused = true)]
    async fn ban_expires_with_paused_time() {
        let mut bans = BanTable::new(4);
        let key = BanKey::Node(NodeId::from_bytes([1; 32]));
        let now = Instant::now();
        bans.ban(key, now + 600 * S, now);
        tokio::time::advance(599 * S).await;
        assert!(bans.is_banned(&key, Instant::now()));
        tokio::time::advance(S).await;
        assert!(!bans.is_banned(&key, Instant::now()));
    }

    #[test]
    fn fifo_map_evicts_in_insertion_order() {
        let mut m = FifoMap::new(2);
        assert!(m.insert_new(1, 'a'));
        assert!(m.insert_new(2, 'b'));
        assert!(!m.insert_new(1, 'z'), "present keys keep their slot");
        assert!(m.insert_new(3, 'c'));
        assert_eq!(m.len(), 2);
        assert!(m.get(&1).is_none());
        assert_eq!(m.get(&2), Some(&'b'));
    }
}
