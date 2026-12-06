//! Address filtering, ported from `grid-net`'s `addr.rs`.
//!
//! An address learned from a remote peer is dialed only if its host (the
//! relay's host for relayed addresses) is globally routable, unless the node
//! allows private addresses. Not routable: IPv4 loopback, private,
//! link-local, unspecified and broadcast; IPv6 loopback, unspecified,
//! unique-local (`fc00::/7`) and link-local (`fe80::/10`); the DNS name
//! `localhost`. Other DNS names count as routable. The result is deduplicated
//! and capped.

use std::net::IpAddr;

use crate::addr::{Addr, Host};

/// Whether `ip` is globally routable.
pub fn is_routable_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !(v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast())
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            !(v6.is_loopback()
                || v6.is_unspecified()
                || (seg0 & 0xfe00) == 0xfc00
                || (seg0 & 0xffc0) == 0xfe80)
        }
    }
}

fn host_of(addr: &Addr) -> &Host {
    match addr {
        Addr::Direct { host, .. } | Addr::Relayed { host, .. } => host,
    }
}

/// Whether `addr` may be dialed: an unspecified IP never; otherwise
/// anything with `allow_private`, else only routable hosts.
pub fn is_dialable(addr: &Addr, allow_private: bool) -> bool {
    match host_of(addr) {
        Host::Ip(ip) if ip.is_unspecified() => false,
        Host::Ip(ip) => allow_private || is_routable_ip(ip),
        Host::Dns(name) => allow_private || !name.eq_ignore_ascii_case("localhost"),
    }
}

/// The dialable addresses of `addrs`, deduplicated, in order, at most `max`.
pub fn filter_addrs<'a>(
    addrs: impl IntoIterator<Item = &'a Addr>,
    allow_private: bool,
    max: usize,
) -> Vec<Addr> {
    let mut out: Vec<Addr> = Vec::new();
    for a in addrs {
        if out.len() >= max {
            break;
        }
        if is_dialable(a, allow_private) && !out.contains(a) {
            out.push(a.clone());
        }
    }
    out
}
