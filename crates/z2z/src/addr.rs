//! `z2z://` addresses.
//!
//! - Direct: `z2z://<node_id hex>@<host>:<port>`
//! - Relayed: `z2z://<target hex>@relay/<relay hex>@<host>:<port>`
//!
//! Host is an IPv4 literal, a bracketed IPv6 literal or a DNS name. Parsing
//! is strict: lowercase 64-character node ids, a port in `1..=65535` without
//! sign or leading zeros, and nothing after the port.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use crate::error::Error;
use crate::identity::NodeId;

const SCHEME: &str = "z2z://";
const RELAY_MARK: &str = "relay/";
/// Longest accepted address string.
const MAX_ADDR_LEN: usize = 512;
/// Longest DNS name (RFC 1035).
const MAX_DNS_LEN: usize = 253;
/// Longest DNS label (RFC 1035).
const MAX_LABEL_LEN: usize = 63;

/// The host part of an address.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Host {
    /// An IP literal.
    Ip(IpAddr),
    /// A DNS name.
    Dns(String),
}

impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(IpAddr::V4(ip)) => write!(f, "{ip}"),
            Self::Ip(IpAddr::V6(ip)) => write!(f, "[{ip}]"),
            Self::Dns(name) => f.write_str(name),
        }
    }
}

/// A z2z address.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Addr {
    /// A node reachable directly over TCP.
    Direct {
        /// The node id the dialer expects.
        node: NodeId,
        /// Where it listens.
        host: Host,
        /// TCP port.
        port: u16,
    },
    /// A node reachable through a relay.
    Relayed {
        /// The node id at the end of the relayed circuit.
        target: NodeId,
        /// The relay's node id.
        relay: NodeId,
        /// Where the relay listens.
        host: Host,
        /// The relay's TCP port.
        port: u16,
    },
}

impl Addr {
    /// The node id this address leads to (the target for relayed addresses).
    pub fn node(&self) -> NodeId {
        match self {
            Self::Direct { node, .. } => *node,
            Self::Relayed { target, .. } => *target,
        }
    }
}

impl fmt::Display for Addr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Direct { node, host, port } => write!(f, "{SCHEME}{node}@{host}:{port}"),
            Self::Relayed {
                target,
                relay,
                host,
                port,
            } => write!(f, "{SCHEME}{target}@{RELAY_MARK}{relay}@{host}:{port}"),
        }
    }
}

impl FromStr for Addr {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Error> {
        parse_addr(s).map_err(|reason| Error::InvalidAddr {
            input: s.chars().take(128).collect(),
            reason,
        })
    }
}

fn parse_addr(s: &str) -> Result<Addr, &'static str> {
    if s.len() > MAX_ADDR_LEN {
        return Err("address too long");
    }
    let rest = s.strip_prefix(SCHEME).ok_or("missing z2z:// scheme")?;
    let (node, rest) = split_node(rest)?;
    if let Some(rest) = rest.strip_prefix(RELAY_MARK) {
        let (relay, rest) = split_node(rest)?;
        let (host, port) = parse_host_port(rest)?;
        return Ok(Addr::Relayed {
            target: node,
            relay,
            host,
            port,
        });
    }
    let (host, port) = parse_host_port(rest)?;
    Ok(Addr::Direct { node, host, port })
}

/// Split `<64 hex>@rest`.
fn split_node(s: &str) -> Result<(NodeId, &str), &'static str> {
    let (hex, rest) = s.split_once('@').ok_or("missing '@' after node id")?;
    let node = hex.parse::<NodeId>().map_err(|_| "bad node id")?;
    Ok((node, rest))
}

fn parse_host_port(s: &str) -> Result<(Host, u16), &'static str> {
    let (host, port) = if let Some(v6) = s.strip_prefix('[') {
        let (ip, rest) = v6.split_once(']').ok_or("unclosed '['")?;
        let ip = ip.parse::<Ipv6Addr>().map_err(|_| "bad IPv6 literal")?;
        let port = rest.strip_prefix(':').ok_or("missing port")?;
        (Host::Ip(IpAddr::V6(ip)), port)
    } else {
        let (host, port) = s.rsplit_once(':').ok_or("missing port")?;
        (parse_host(host)?, port)
    };
    Ok((host, parse_port(port)?))
}

fn parse_host(host: &str) -> Result<Host, &'static str> {
    if host.is_empty() {
        return Err("empty host");
    }
    if host.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        let ip = host.parse::<Ipv4Addr>().map_err(|_| "bad IPv4 literal")?;
        return Ok(Host::Ip(IpAddr::V4(ip)));
    }
    check_dns(host)?;
    Ok(Host::Dns(host.to_string()))
}

fn check_dns(name: &str) -> Result<(), &'static str> {
    if name.len() > MAX_DNS_LEN {
        return Err("DNS name too long");
    }
    for label in name.split('.') {
        let ok_len = !label.is_empty() && label.len() <= MAX_LABEL_LEN;
        let ok_chars = label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-');
        let ok_edges = !label.starts_with('-') && !label.ends_with('-');
        if !(ok_len && ok_chars && ok_edges) {
            return Err("bad DNS name");
        }
    }
    Ok(())
}

fn parse_port(port: &str) -> Result<u16, &'static str> {
    let digits = !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit());
    if !digits || port.starts_with('0') {
        return Err("bad port");
    }
    port.parse::<u16>().map_err(|_| "bad port")
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "0101010101010101010101010101010101010101010101010101010101010101";
    const B: &str = "abababababababababababababababababababababababababababababababab";

    #[test]
    fn round_trips() {
        let cases = [
            format!("z2z://{A}@127.0.0.1:4001"),
            format!("z2z://{A}@[::1]:4001"),
            format!("z2z://{A}@[2001:db8::7]:65535"),
            format!("z2z://{A}@relay.example.org:1"),
            format!("z2z://{A}@relay:443"),
            format!("z2z://{A}@relay/{B}@10.0.0.1:4001"),
            format!("z2z://{A}@relay/{B}@[fe80::1]:9"),
            format!("z2z://{A}@relay/{B}@relay-1.grid.example:4001"),
        ];
        for s in cases {
            let a: Addr = s.parse().unwrap_or_else(|e| panic!("{s}: {e}"));
            assert_eq!(a.to_string(), s);
        }
    }

    #[test]
    fn parses_fields() {
        let s = format!("z2z://{A}@relay/{B}@host.example:7");
        let Ok(Addr::Relayed {
            target,
            relay,
            host,
            port,
        }) = s.parse::<Addr>()
        else {
            panic!("expected relayed");
        };
        assert_eq!(target.to_string(), A);
        assert_eq!(relay.to_string(), B);
        assert_eq!(host, Host::Dns("host.example".into()));
        assert_eq!(port, 7);
        let d: Addr = format!("z2z://{A}@1.2.3.4:5").parse().unwrap();
        assert_eq!(d.node().to_string(), A);
    }

    #[test]
    fn rejects_bad_input() {
        let upper = A.to_uppercase().replace('1', "F");
        let long_label = "a".repeat(64);
        let bad = [
            format!("{A}@127.0.0.1:1"),
            format!("z2y://{A}@127.0.0.1:1"),
            format!("z2z://{}@127.0.0.1:1", &A[..63]),
            format!("z2z://{A}0@127.0.0.1:1"),
            format!("z2z://{upper}@127.0.0.1:1"),
            format!("z2z://{}g@127.0.0.1:1", &A[..63]),
            format!("z2z://{A}127.0.0.1:1"),
            format!("z2z://{A}@:1"),
            format!("z2z://{A}@127.0.0.1"),
            format!("z2z://{A}@127.0.0.1:"),
            format!("z2z://{A}@127.0.0.1:0"),
            format!("z2z://{A}@127.0.0.1:65536"),
            format!("z2z://{A}@127.0.0.1:080"),
            format!("z2z://{A}@127.0.0.1:+80"),
            format!("z2z://{A}@127.0.0.1:80/x"),
            format!("z2z://{A}@127.0.0.1:80 "),
            format!("z2z://{A}@127.0.0.1:80x"),
            format!("z2z://{A}@1.2.3.256:80"),
            format!("z2z://{A}@1.2.3:80"),
            format!("z2z://{A}@::1:80"),
            format!("z2z://{A}@[::1]"),
            format!("z2z://{A}@[::1]80"),
            format!("z2z://{A}@[::g]:80"),
            format!("z2z://{A}@[::1:80"),
            format!("z2z://{A}@[::1]:80:1"),
            format!("z2z://{A}@host_name:80"),
            format!("z2z://{A}@-host:80"),
            format!("z2z://{A}@host..example:80"),
            format!("z2z://{A}@{long_label}.example:80"),
            format!("z2z://{A}@relay/{B}"),
            format!("z2z://{A}@relay/{B}@"),
            format!("z2z://{A}@relay/{}@1.2.3.4:5", &B[..62]),
            format!("z2z://{A}@relay/@1.2.3.4:5"),
            format!("z2z://{A}@relay/{B}@1.2.3.4:5/"),
            format!("z2z://{A}@{}:1", "a.".repeat(300)),
            String::new(),
        ];
        for s in bad {
            assert!(
                matches!(s.parse::<Addr>(), Err(Error::InvalidAddr { .. })),
                "accepted {s:?}"
            );
        }
    }
}
