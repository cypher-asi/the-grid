//! Per-IP fixed-window rate limit for inbound handshakes. The table of
//! tracked IPs is bounded; when it is full of live windows, new IPs are
//! refused until windows expire.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Duration;

use tokio::time::Instant;

pub(crate) struct RateLimiter {
    per_window: u32,
    window: Duration,
    max_ips: usize,
    seen: HashMap<IpAddr, (Instant, u32)>,
}

impl RateLimiter {
    pub(crate) fn new(per_window: u32, window: Duration, max_ips: usize) -> Self {
        Self {
            per_window,
            window,
            max_ips,
            seen: HashMap::new(),
        }
    }

    /// Count one attempt from `ip`; `false` means refuse it.
    pub(crate) fn allow(&mut self, ip: IpAddr, now: Instant) -> bool {
        if !self.seen.contains_key(&ip) && self.seen.len() >= self.max_ips {
            self.prune(now);
            if self.seen.len() >= self.max_ips {
                return false;
            }
        }
        let window = self.window;
        let entry = self.seen.entry(ip).or_insert((now, 0));
        if now.saturating_duration_since(entry.0) >= window {
            *entry = (now, 0);
        }
        if entry.1 >= self.per_window {
            return false;
        }
        entry.1 += 1;
        true
    }

    fn prune(&mut self, now: Instant) {
        let window = self.window;
        self.seen
            .retain(|_, (start, _)| now.saturating_duration_since(*start) < window);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn ip(n: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, n))
    }

    #[test]
    fn limits_per_ip_per_window() {
        let t0 = Instant::now();
        let mut rl = RateLimiter::new(2, Duration::from_secs(10), 16);
        assert!(rl.allow(ip(1), t0));
        assert!(rl.allow(ip(1), t0));
        assert!(!rl.allow(ip(1), t0 + Duration::from_secs(9)));
        assert!(rl.allow(ip(2), t0), "other IPs are independent");
        assert!(
            rl.allow(ip(1), t0 + Duration::from_secs(10)),
            "window reset"
        );
    }

    #[test]
    fn table_is_bounded() {
        let t0 = Instant::now();
        let mut rl = RateLimiter::new(8, Duration::from_secs(10), 2);
        assert!(rl.allow(ip(1), t0));
        assert!(rl.allow(ip(2), t0));
        assert!(!rl.allow(ip(3), t0), "full table refuses new IPs");
        assert!(rl.allow(ip(1), t0), "known IPs still count");
        assert!(
            rl.allow(ip(3), t0 + Duration::from_secs(10)),
            "expired pruned"
        );
        assert!(rl.seen.len() <= 2);
    }
}
