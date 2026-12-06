//! Pure multiaddr helpers: normalization and routability checks.

use libp2p::multiaddr::Protocol;
use libp2p::{Multiaddr, PeerId};

pub(crate) fn strip_p2p_suffix(addr: &Multiaddr) -> Multiaddr {
    addr.iter()
        .filter(|p| !matches!(p, Protocol::P2p(_)))
        .collect()
}

/// Normalize a multiaddr for Kademlia storage.
///
/// Direct addresses: strip all `/p2p/` segments (Kademlia stores peer ID
/// separately). Circuit addresses: rebuild canonical
/// `<transport>/p2p/<relay>/p2p-circuit/p2p/<dest>` form.
pub(crate) fn normalize_multiaddr(addr: &Multiaddr) -> Multiaddr {
    let has_circuit = addr.iter().any(|p| matches!(p, Protocol::P2pCircuit));

    if !has_circuit {
        return strip_p2p_suffix(addr);
    }

    let mut transport = Multiaddr::empty();
    let mut relay_peer = None;
    let mut dest_peer = None;
    let mut past_circuit = false;

    for proto in addr.iter() {
        if matches!(&proto, Protocol::P2pCircuit) {
            past_circuit = true;
            continue;
        }
        if let Protocol::P2p(ref peer) = proto {
            if past_circuit {
                if dest_peer.is_none() {
                    dest_peer = Some(*peer);
                }
            } else {
                relay_peer = Some(*peer);
            }
            continue;
        }
        if !past_circuit {
            transport = transport.with(proto);
        }
    }

    let mut result = transport;
    if let Some(relay) = relay_peer {
        result = result.with(Protocol::P2p(relay));
    }
    result = result.with(Protocol::P2pCircuit);
    if let Some(dest) = dest_peer {
        result = result.with(Protocol::P2p(dest));
    }
    result
}

/// Returns true when every IP in the multiaddr is globally routable
/// (not loopback, private, link-local, or unspecified).
pub(crate) fn is_globally_routable(addr: &Multiaddr) -> bool {
    for proto in addr.iter() {
        match proto {
            Protocol::Ip4(ip) => {
                if ip.is_loopback()
                    || ip.is_private()
                    || ip.is_link_local()
                    || ip.is_unspecified()
                    || ip.is_broadcast()
                {
                    return false;
                }
            }
            Protocol::Ip6(ip) => {
                if ip.is_loopback() || ip.is_unspecified() {
                    return false;
                }
            }
            _ => {}
        }
    }
    true
}

pub(crate) fn is_peer_circuit_addr_via_relay(
    addr: &Multiaddr,
    peer_id: PeerId,
    relay_id: PeerId,
) -> bool {
    let mut saw_circuit = false;
    let mut relay_before_circuit = None;
    let mut dest_after_circuit = None;

    for proto in addr.iter() {
        match proto {
            Protocol::P2pCircuit => saw_circuit = true,
            Protocol::P2p(pid) if !saw_circuit => relay_before_circuit = Some(pid),
            Protocol::P2p(pid) => {
                if dest_after_circuit.is_none() {
                    dest_after_circuit = Some(pid);
                }
            }
            _ => {}
        }
    }

    saw_circuit
        && relay_before_circuit == Some(relay_id)
        && dest_after_circuit == Some(peer_id)
        && is_globally_routable(addr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    fn peer_id_a() -> PeerId {
        PeerId::from_str("12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN").unwrap()
    }

    fn peer_id_b() -> PeerId {
        PeerId::from_str("12D3KooWGzBLb7F5rUFtj6VqPxRQySmRsLeFmh9G7zhHWGmSqUir").unwrap()
    }

    #[test]
    fn normalize_direct_addr_strips_p2p() {
        let addr: Multiaddr = format!("/ip4/1.2.3.4/tcp/4001/p2p/{}", peer_id_a())
            .parse()
            .unwrap();
        let norm = normalize_multiaddr(&addr);
        assert_eq!(norm.to_string(), "/ip4/1.2.3.4/tcp/4001");
    }

    #[test]
    fn normalize_direct_addr_without_p2p_unchanged() {
        let addr: Multiaddr = "/ip4/10.0.0.1/tcp/5000".parse().unwrap();
        let norm = normalize_multiaddr(&addr);
        assert_eq!(norm, addr);
    }

    #[test]
    fn normalize_circuit_addr_canonical_form() {
        let raw = format!(
            "/ip4/1.2.3.4/tcp/4001/p2p/{}/p2p-circuit/p2p/{}",
            peer_id_a(),
            peer_id_b()
        );
        let addr: Multiaddr = raw.parse().unwrap();
        let norm = normalize_multiaddr(&addr);
        let expected = format!(
            "/ip4/1.2.3.4/tcp/4001/p2p/{}/p2p-circuit/p2p/{}",
            peer_id_a(),
            peer_id_b()
        );
        assert_eq!(norm.to_string(), expected);
    }

    #[test]
    fn normalize_circuit_without_dest_peer() {
        let raw = format!("/ip4/1.2.3.4/tcp/4001/p2p/{}/p2p-circuit", peer_id_a());
        let addr: Multiaddr = raw.parse().unwrap();
        let norm = normalize_multiaddr(&addr);
        let expected = format!("/ip4/1.2.3.4/tcp/4001/p2p/{}/p2p-circuit", peer_id_a());
        assert_eq!(norm.to_string(), expected);
    }

    #[test]
    fn normalize_circuit_without_relay_peer() {
        let raw = format!("/ip4/1.2.3.4/tcp/4001/p2p-circuit/p2p/{}", peer_id_b());
        let addr: Multiaddr = raw.parse().unwrap();
        let norm = normalize_multiaddr(&addr);
        let expected = format!("/ip4/1.2.3.4/tcp/4001/p2p-circuit/p2p/{}", peer_id_b());
        assert_eq!(norm.to_string(), expected);
    }

    // ── strip_p2p_suffix ───────────────────────────────────────────────

    #[test]
    fn strip_p2p_removes_peer_id() {
        let addr: Multiaddr = format!("/ip4/1.2.3.4/tcp/9999/p2p/{}", peer_id_a())
            .parse()
            .unwrap();
        assert_eq!(strip_p2p_suffix(&addr).to_string(), "/ip4/1.2.3.4/tcp/9999");
    }

    #[test]
    fn strip_p2p_noop_without_p2p() {
        let addr: Multiaddr = "/ip4/10.0.0.1/udp/3000".parse().unwrap();
        assert_eq!(strip_p2p_suffix(&addr), addr);
    }

    // ── is_globally_routable ───────────────────────────────────────────

    #[test]
    fn routable_public_ipv4() {
        let addr: Multiaddr = "/ip4/8.8.8.8/tcp/443".parse().unwrap();
        assert!(is_globally_routable(&addr));
    }

    #[test]
    fn not_routable_loopback_ipv4() {
        let addr: Multiaddr = "/ip4/127.0.0.1/tcp/4001".parse().unwrap();
        assert!(!is_globally_routable(&addr));
    }

    #[test]
    fn not_routable_private_ipv4() {
        let addr: Multiaddr = "/ip4/192.168.1.1/tcp/4001".parse().unwrap();
        assert!(!is_globally_routable(&addr));
    }

    #[test]
    fn not_routable_link_local_ipv4() {
        let addr: Multiaddr = "/ip4/169.254.1.1/tcp/4001".parse().unwrap();
        assert!(!is_globally_routable(&addr));
    }

    #[test]
    fn not_routable_unspecified_ipv4() {
        let addr: Multiaddr = "/ip4/0.0.0.0/tcp/4001".parse().unwrap();
        assert!(!is_globally_routable(&addr));
    }

    #[test]
    fn not_routable_broadcast_ipv4() {
        let addr: Multiaddr = "/ip4/255.255.255.255/tcp/4001".parse().unwrap();
        assert!(!is_globally_routable(&addr));
    }

    #[test]
    fn routable_public_ipv6() {
        let addr: Multiaddr = "/ip6/2607:f8b0:4004:800::200e/tcp/443".parse().unwrap();
        assert!(is_globally_routable(&addr));
    }

    #[test]
    fn not_routable_loopback_ipv6() {
        let addr: Multiaddr = "/ip6/::1/tcp/4001".parse().unwrap();
        assert!(!is_globally_routable(&addr));
    }

    #[test]
    fn not_routable_unspecified_ipv6() {
        let addr: Multiaddr = "/ip6/::/tcp/4001".parse().unwrap();
        assert!(!is_globally_routable(&addr));
    }

    // ── is_peer_circuit_addr_via_relay ──────────────────────────────────

    #[test]
    fn circuit_addr_matches_relay_and_dest() {
        let relay = peer_id_a();
        let dest = peer_id_b();
        let addr: Multiaddr = format!(
            "/ip4/8.8.8.8/tcp/4001/p2p/{}/p2p-circuit/p2p/{}",
            relay, dest
        )
        .parse()
        .unwrap();
        assert!(is_peer_circuit_addr_via_relay(&addr, dest, relay));
    }

    #[test]
    fn circuit_addr_wrong_relay_rejected() {
        let relay = peer_id_a();
        let dest = peer_id_b();
        let addr: Multiaddr = format!(
            "/ip4/8.8.8.8/tcp/4001/p2p/{}/p2p-circuit/p2p/{}",
            dest, dest
        )
        .parse()
        .unwrap();
        assert!(!is_peer_circuit_addr_via_relay(&addr, dest, relay));
    }

    #[test]
    fn circuit_addr_non_routable_rejected() {
        let relay = peer_id_a();
        let dest = peer_id_b();
        let addr: Multiaddr = format!(
            "/ip4/127.0.0.1/tcp/4001/p2p/{}/p2p-circuit/p2p/{}",
            relay, dest
        )
        .parse()
        .unwrap();
        assert!(!is_peer_circuit_addr_via_relay(&addr, dest, relay));
    }

    #[test]
    fn non_circuit_addr_rejected() {
        let relay = peer_id_a();
        let dest = peer_id_b();
        let addr: Multiaddr = format!("/ip4/8.8.8.8/tcp/4001/p2p/{}", dest)
            .parse()
            .unwrap();
        assert!(!is_peer_circuit_addr_via_relay(&addr, dest, relay));
    }
}
