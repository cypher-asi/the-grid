//! Relay tests: two nodes without listeners connect through a relay that
//! sees only ciphertext; tampering, caps and reservation bounds.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use super::server::RelayServerConfig;
use crate::{Addr, Channel, Error, Event, LocalSigner, Node, NodeConfig, NodeId};

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const GUARD: Duration = Duration::from_secs(30);

fn base() -> NodeConfig {
    let mut c = NodeConfig::default();
    c.tcp.handshakes_per_ip = 1000;
    c.peers.target_peers = 0;
    c
}

async fn start(seed: u8, c: NodeConfig) -> Node {
    Node::start(c, Arc::new(LocalSigner::from_seed(&[seed; 32])))
        .await
        .unwrap()
}

async fn relay(f: impl FnOnce(&mut RelayServerConfig)) -> Node {
    let mut c = base();
    c.listen = vec![SocketAddr::new(LOOPBACK, 0)];
    let mut s = RelayServerConfig::default();
    f(&mut s);
    c.relay.server = Some(s);
    start(100, c).await
}

/// A node with no listener: reachable only through a relay.
async fn hidden(seed: u8) -> Node {
    start(seed, base()).await
}

async fn wait_for<T>(n: &Node, mut pick: impl FnMut(Event) -> Option<T>) -> T {
    let fut = async {
        loop {
            if let Some(t) = pick(n.next_event().await) {
                return t;
            }
        }
    };
    tokio::time::timeout(GUARD, fut).await.unwrap()
}

async fn connected(n: &Node, want: NodeId) {
    wait_for(n, |e| {
        matches!(e, Event::PeerConnected { peer, .. } if peer == want).then_some(())
    })
    .await;
}

async fn disconnected(n: &Node, want: NodeId) {
    wait_for(n, |e| {
        matches!(e, Event::PeerDisconnected { peer } if peer == want).then_some(())
    })
    .await;
}

/// R relays; B reserves on R; A dials B through R.
async fn setup(r: &Node, a: &Node, b: &Node) -> Addr {
    let r_addr = r.local_addrs()[0].clone();
    let relayed = b.reserve(&r_addr).await.unwrap();
    assert_eq!(relayed.node(), b.node_id());
    assert!(b.local_record().addrs().contains(&relayed));
    assert_eq!(a.dial(&relayed).await.unwrap(), b.node_id());
    connected(b, a.node_id()).await;
    relayed
}

/// Answer one request on `n` with `peer || body`.
async fn answer_one(n: &Node) {
    let (peer, body, responder) = wait_for(n, |e| match e {
        Event::InboundRequest {
            peer,
            body,
            responder,
            ..
        } => Some((peer, body, responder)),
        _ => None,
    })
    .await;
    let mut out = peer.as_bytes().to_vec();
    out.extend_from_slice(&body);
    responder.respond(out).await.unwrap();
}

#[tokio::test]
async fn hidden_nodes_connect_through_relay() {
    let r = relay(|_| {}).await;
    let (a, b) = (hidden(1).await, hidden(2).await);
    setup(&r, &a, &b).await;
    // Both ends authenticated each other end to end; the relay is a
    // separate peer of each.
    let conn = a.shared.conn(&b.node_id()).unwrap();
    assert_eq!(conn.relay, Some(r.node_id()));
    assert_eq!(NodeId::from_verifying_key(&conn.peer_key), b.node_id());
    let back = b.shared.conn(&a.node_id()).unwrap();
    assert_eq!(NodeId::from_verifying_key(&back.peer_key), a.node_id());
    assert!(!r.peers().is_empty());
    // Requests both ways, including one larger than a relay data chunk.
    let big = vec![7u8; 100_000];
    let (resp, ()) = tokio::join!(a.request(b.node_id(), 1, big.clone()), answer_one(&b));
    let resp = resp.unwrap();
    assert_eq!(&resp[..32], a.node_id().as_bytes());
    assert_eq!(&resp[32..], big.as_slice());
    let (resp, ()) = tokio::join!(b.request(a.node_id(), 1, b"hi".to_vec()), answer_one(&a));
    assert_eq!(&resp.unwrap()[32..], b"hi");
    // Channel messages.
    let ch = Channel::public("relay-test");
    a.subscribe(&ch).unwrap();
    b.subscribe(&ch).unwrap();
    let sent = async {
        while a.publish(&ch, b"over the relay").unwrap() == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(GUARD, sent).await.unwrap();
    let (sender, body, via) = wait_for(&b, |e| match e {
        Event::ChannelMessage {
            sender, body, via, ..
        } => Some((sender, body, via)),
        _ => None,
    })
    .await;
    assert_eq!((sender, via), (a.node_id(), a.node_id()));
    assert_eq!(body, b"over the relay");
}

#[tokio::test]
async fn unreserved_target_and_non_relay_are_refused() {
    let r = relay(|_| {}).await;
    let (a, b) = (hidden(1).await, hidden(2).await);
    let r_addr = r.local_addrs()[0].clone();
    let Addr::Direct { host, port, .. } = r_addr.clone() else {
        unreachable!()
    };
    let via_r = Addr::Relayed {
        target: b.node_id(),
        relay: r.node_id(),
        host,
        port,
    };
    assert!(matches!(a.dial(&via_r).await, Err(Error::NotConnected(_))));
    // A plain node refuses reservations.
    let mut c = base();
    c.listen = vec![SocketAddr::new(LOOPBACK, 0)];
    let plain = start(50, c).await;
    let res = b.reserve(&plain.local_addrs()[0]).await;
    assert!(matches!(res, Err(Error::Unsupported(_))), "{res:?}");
}

#[tokio::test]
async fn tampering_relay_fails_closed() {
    let r = relay(|_| {}).await;
    let (a, b) = (hidden(1).await, hidden(2).await);
    let relayed = setup(&r, &a, &b).await;
    let server = r.shared.relay.server.clone().unwrap();
    server.tamper.store(true, Ordering::SeqCst);
    let res = a
        .request_with_timeout(b.node_id(), 1, b"x".to_vec(), Duration::from_secs(5))
        .await;
    assert!(res.is_err());
    disconnected(&a, b.node_id()).await;
    assert!(a.shared.conn(&b.node_id()).is_none());
    // A fresh circuit through the tampering relay cannot even finish the
    // handshake.
    assert!(a.dial(&relayed).await.is_err());
    assert!(a.shared.conn(&b.node_id()).is_none());
}

#[tokio::test]
async fn circuit_byte_cap_closes_it() {
    let r = relay(|s| s.circuit_max_bytes = 64 * 1024).await;
    let (a, b) = (hidden(1).await, hidden(2).await);
    setup(&r, &a, &b).await;
    let res = a
        .request_with_timeout(b.node_id(), 1, vec![0u8; 200_000], Duration::from_secs(5))
        .await;
    assert!(res.is_err());
    disconnected(&a, b.node_id()).await;
    // The relay connections themselves stay up.
    assert!(a.peers().contains(&r.node_id()));
}

#[tokio::test]
async fn circuit_time_cap_closes_it() {
    let r = relay(|s| s.circuit_max_duration = Duration::from_secs(2)).await;
    let (a, b) = (hidden(1).await, hidden(2).await);
    setup(&r, &a, &b).await;
    let t = tokio::time::Instant::now();
    disconnected(&a, b.node_id()).await;
    assert!(t.elapsed() < Duration::from_secs(10));
    disconnected(&b, a.node_id()).await;
}

#[tokio::test]
async fn reservations_are_bounded() {
    let r = relay(|s| s.max_reservations = 1).await;
    let (b, c) = (hidden(2).await, hidden(3).await);
    let r_addr = r.local_addrs()[0].clone();
    b.reserve(&r_addr).await.unwrap();
    // Renewing an existing reservation is allowed.
    b.reserve(&r_addr).await.unwrap();
    let res = c.reserve(&r_addr).await;
    assert!(matches!(res, Err(Error::Limit(_))), "{res:?}");
    let server = r.shared.relay.server.clone().unwrap();
    assert_eq!(server.reservation_count(), 1);
    // When B leaves, its slot frees up.
    assert!(b.disconnect(&r.node_id()));
    let freed = async {
        while c.reserve(&r_addr).await.is_err() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    tokio::time::timeout(GUARD, freed).await.unwrap();
}

#[test]
fn relay_messages_roundtrip_and_parse_strictly() {
    use super::{Msg, MAX_DATA};
    let n = NodeId::from_bytes([9; 32]);
    let data = [1u8; 10];
    let msgs = [
        Msg::Reserve,
        Msg::ReserveOk { ttl_secs: 3600 },
        Msg::ReserveErr { code: 2 },
        Msg::Connect {
            circuit: 1,
            target: n,
        },
        Msg::Incoming {
            circuit: 1 << 63,
            source: n,
        },
        Msg::ConnectOk { circuit: 5 },
        Msg::ConnectErr {
            circuit: 5,
            code: 3,
        },
        Msg::DataToRelay {
            circuit: 5,
            bytes: &data,
        },
        Msg::CloseToRelay { circuit: 5 },
        Msg::DataFromRelay {
            circuit: 5,
            bytes: &data,
        },
        Msg::CloseFromRelay { circuit: 5 },
    ];
    for m in &msgs {
        let enc = m.encode();
        assert_eq!(&Msg::decode(&enc).unwrap(), m);
        let mut long = enc.clone();
        long.push(0);
        // Data messages absorb trailing bytes as data; the rest reject them.
        if !matches!(m, Msg::DataToRelay { .. } | Msg::DataFromRelay { .. }) {
            assert!(Msg::decode(&long).is_err());
            assert!(Msg::decode(&enc[..enc.len() - 1]).is_err());
        }
    }
    assert!(Msg::decode(&[]).is_err());
    assert!(Msg::decode(&[0x0c]).is_err());
    let empty = Msg::DataToRelay {
        circuit: 1,
        bytes: &[],
    }
    .encode();
    assert!(Msg::decode(&empty).is_err());
    let big = vec![0u8; MAX_DATA + 1];
    let too_big = Msg::DataToRelay {
        circuit: 1,
        bytes: &big,
    }
    .encode();
    assert!(Msg::decode(&too_big).is_err());
}
