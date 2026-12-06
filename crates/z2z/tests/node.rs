//! Node tests over loopback TCP: request/response, connection limits and
//! channel propagation. Adversarial channel tests live in
//! `src/channel/tests.rs` (they craft raw envelopes).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use z2z::{
    Addr, Channel, Error, Event, Host, LocalSigner, Node, NodeConfig, NodeId, RateLimit, Refusal,
    Responder,
};

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
/// Guard against hangs only.
const GUARD: Duration = Duration::from_secs(30);
/// How long "nothing else arrives" is watched.
const QUIET: Duration = Duration::from_millis(500);

fn config() -> NodeConfig {
    let mut c = NodeConfig {
        listen: vec![SocketAddr::new(LOOPBACK, 0)],
        ..NodeConfig::default()
    };
    c.tcp.handshakes_per_ip = 1000;
    c
}

async fn node_with(seed: u8, f: impl FnOnce(&mut NodeConfig)) -> Arc<Node> {
    let mut c = config();
    f(&mut c);
    let signer = Arc::new(LocalSigner::from_seed(&[seed; 32]));
    Arc::new(Node::start(c, signer).await.unwrap())
}

async fn node(seed: u8) -> Arc<Node> {
    node_with(seed, |_| {}).await
}

fn addr(n: &Node) -> Addr {
    n.local_addrs()[0].clone()
}

/// Pull events until `pick` returns something; other events are dropped.
async fn wait_for<T>(n: &Node, mut pick: impl FnMut(Event) -> Option<T>) -> T {
    let fut = async {
        loop {
            if let Some(t) = pick(n.next_event().await) {
                return t;
            }
        }
    };
    tokio::time::timeout(GUARD, fut).await.expect("event")
}

/// Dial and wait until both sides report the connection.
async fn connect(a: &Node, b: &Node) {
    let (an, bn) = (a.node_id(), b.node_id());
    assert_eq!(a.dial(&addr(b)).await.unwrap(), bn);
    wait_for(a, |e| {
        matches!(e, Event::PeerConnected { peer, .. } if peer == bn).then_some(())
    })
    .await;
    wait_for(b, |e| {
        matches!(e, Event::PeerConnected { peer, .. } if peer == an).then_some(())
    })
    .await;
}

/// Serve requests on `n`: protocol 1 echoes `peer || body`, protocol 7
/// hands the responder to the returned queue.
fn serve(n: Arc<Node>) -> mpsc::Receiver<Responder> {
    let (tx, rx) = mpsc::channel(64);
    tokio::spawn(async move {
        loop {
            if let Event::InboundRequest {
                peer,
                protocol,
                body,
                responder,
            } = n.next_event().await
            {
                assert_eq!(responder.peer(), peer);
                if protocol == 7 {
                    let _ = tx.send(responder).await;
                } else {
                    let mut out = peer.as_bytes().to_vec();
                    out.extend_from_slice(&body);
                    responder.respond(out).await.unwrap();
                }
            }
        }
    });
    rx
}

#[tokio::test]
async fn three_nodes_request_response_and_timeout() {
    let (a, b, c) = (node(1).await, node(2).await, node(3).await);
    connect(&a, &b).await;
    connect(&c, &b).await;
    let mut held = serve(Arc::clone(&b));
    for n in [&a, &c] {
        let resp = n.request(b.node_id(), 1, b"ping".to_vec()).await.unwrap();
        assert_eq!(&resp[..32], n.node_id().as_bytes(), "sender is the peer");
        assert_eq!(&resp[32..], b"ping");
    }
    // A and C are not connected to each other.
    let res = a.request(c.node_id(), 1, vec![]).await;
    assert!(matches!(res, Err(Error::NotConnected(_))), "{res:?}");
    // A held responder makes the request time out.
    let res = a
        .request_with_timeout(b.node_id(), 7, vec![], Duration::from_millis(300))
        .await;
    assert!(matches!(res, Err(Error::Timeout(_))), "{res:?}");
    // Dropping a responder sends an error response.
    let req = tokio::spawn({
        let (a, b) = (Arc::clone(&a), b.node_id());
        async move { a.request(b, 7, vec![]).await }
    });
    let _late = held.recv().await.unwrap();
    drop(held.recv().await.unwrap());
    let res = req.await.unwrap();
    assert!(
        matches!(res, Err(Error::Refused(Refusal::Declined))),
        "{res:?}"
    );
}

#[tokio::test]
async fn inbound_concurrency_cap_refuses_excess() {
    let a = node(1).await;
    let b = node_with(2, |c| c.max_inbound_requests = 2).await;
    connect(&a, &b).await;
    let mut held = serve(Arc::clone(&b));
    let mut pending = Vec::new();
    for _ in 0..2 {
        let (a, b) = (Arc::clone(&a), b.node_id());
        pending.push(tokio::spawn(async move { a.request(b, 7, vec![]).await }));
    }
    let r1 = held.recv().await.unwrap();
    let r2 = held.recv().await.unwrap();
    let res = a.request(b.node_id(), 7, vec![]).await;
    assert!(matches!(res, Err(Error::Refused(Refusal::Busy))), "{res:?}");
    r1.respond(b"one".to_vec()).await.unwrap();
    r2.respond(b"two".to_vec()).await.unwrap();
    for p in pending {
        assert!(p.await.unwrap().is_ok());
    }
    // Slots are free again.
    let resp = a.request(b.node_id(), 1, b"x".to_vec()).await.unwrap();
    assert_eq!(&resp[32..], b"x");
}

#[tokio::test]
async fn inbound_rate_limit_refuses_excess() {
    let a = node(1).await;
    let b = node_with(2, |c| {
        c.request_rate = RateLimit {
            burst: 3,
            per_sec: 1,
        }
    })
    .await;
    connect(&a, &b).await;
    let _held = serve(Arc::clone(&b));
    for _ in 0..3 {
        a.request(b.node_id(), 1, vec![]).await.unwrap();
    }
    let res = a.request(b.node_id(), 1, vec![]).await;
    assert!(
        matches!(res, Err(Error::Refused(Refusal::RateLimited))),
        "{res:?}"
    );
    tokio::time::sleep(Duration::from_millis(1100)).await;
    a.request(b.node_id(), 1, vec![]).await.unwrap();
}

#[tokio::test]
async fn inbound_connection_limit() {
    let a = node_with(1, |c| c.max_inbound = 1).await;
    let (b, c) = (node(2).await, node(3).await);
    connect(&b, &a).await;
    // The handshake succeeds, then A drops the connection.
    let cn = c.dial(&addr(&a)).await.unwrap();
    wait_for(&c, |e| {
        matches!(e, Event::PeerDisconnected { peer } if peer == cn).then_some(())
    })
    .await;
    assert_eq!(a.peers(), vec![b.node_id()]);
}

#[tokio::test]
async fn outbound_connection_limit() {
    let a = node_with(1, |c| c.max_outbound = 1).await;
    let (b, c) = (node(2).await, node(3).await);
    connect(&a, &b).await;
    let res = a.dial(&addr(&c)).await;
    assert!(matches!(res, Err(Error::Limit(_))), "{res:?}");
    wait_for(&a, |e| matches!(e, Event::DialFailed { .. }).then_some(())).await;
    // Dialing a connected peer again is a no-op.
    assert_eq!(a.dial(&addr(&b)).await.unwrap(), b.node_id());
    assert_eq!(a.peers(), vec![b.node_id()]);
}

#[tokio::test]
async fn simultaneous_dials_keep_one_connection() {
    let (a, b) = (node(1).await, node(2).await);
    let (addr_a, addr_b) = (addr(&a), addr(&b));
    let (ra, rb) = tokio::join!(a.dial(&addr_b), b.dial(&addr_a));
    assert_eq!(ra.unwrap(), b.node_id());
    assert_eq!(rb.unwrap(), a.node_id());
    tokio::time::sleep(QUIET).await;
    assert_eq!(a.peers(), vec![b.node_id()]);
    assert_eq!(b.peers(), vec![a.node_id()]);
    let _s = serve(Arc::clone(&b));
    a.request(b.node_id(), 1, vec![]).await.unwrap();
}

#[tokio::test]
async fn relayed_dial_through_itself_is_refused_and_disconnect_works() {
    let (a, b) = (node(1).await, node(2).await);
    let relayed = Addr::Relayed {
        target: b.node_id(),
        relay: b.node_id(),
        host: Host::Ip(LOOPBACK),
        port: 1,
    };
    assert!(matches!(a.dial(&relayed).await, Err(Error::Config(_))));
    connect(&a, &b).await;
    assert!(a.disconnect(&b.node_id()));
    let an = a.node_id();
    wait_for(&b, |e| {
        matches!(e, Event::PeerDisconnected { peer } if peer == an).then_some(())
    })
    .await;
    assert!(b.peers().is_empty());
}

/// Channel messages on `n` as `(sender, body, via)`, other events dropped.
async fn next_msg(n: &Node) -> (NodeId, Vec<u8>, NodeId) {
    wait_for(n, |e| match e {
        Event::ChannelMessage {
            sender, body, via, ..
        } => Some((sender, body, via)),
        _ => None,
    })
    .await
}

/// No channel message arrives on `n` for [`QUIET`].
async fn assert_quiet(n: &Node) {
    let res = tokio::time::timeout(QUIET, next_msg(n)).await;
    assert!(res.is_err(), "unexpected message {res:?}");
}

#[tokio::test]
async fn publish_reaches_two_hops_exactly_once() {
    let ch = Channel::public("news");
    let a = node(1).await;
    let (b, c, d) = (node(2).await, node(3).await, node(4).await);
    for n in [&b, &c, &d] {
        assert!(n.subscribe(&ch).unwrap());
    }
    // A - B - C and A - D - C: C is two hops away on two paths.
    connect(&a, &b).await;
    connect(&a, &d).await;
    connect(&b, &c).await;
    connect(&d, &c).await;
    tokio::time::sleep(QUIET).await;
    assert_eq!(a.publish(&ch, b"hello").unwrap(), 2);
    let (sender, body, via) = next_msg(&c).await;
    assert_eq!((sender, body.as_slice()), (a.node_id(), &b"hello"[..]));
    assert!(via == b.node_id() || via == d.node_id());
    for n in [&b, &d] {
        assert_eq!(next_msg(n).await.0, a.node_id());
    }
    for n in [&b, &c, &d] {
        assert_quiet(n).await;
    }
    // After unsubscribing, C gets nothing (B and D stop forwarding to it).
    assert!(c.unsubscribe(&ch));
    tokio::time::sleep(QUIET).await;
    a.publish(&ch, b"again").unwrap();
    assert_eq!(next_msg(&b).await.1, b"again");
    assert_quiet(&c).await;
}

#[tokio::test]
async fn policy_hook_can_veto() {
    let ch = Channel::encrypted("sector");
    let a = node(1).await;
    let b = node_with(2, |c| {
        c.policy = Some(Arc::new(|meta, body| {
            assert_eq!(meta.mode, z2z::Mode::Encrypted);
            !body.starts_with(b"veto")
        }))
    })
    .await;
    let c = node(3).await;
    b.subscribe(&ch).unwrap();
    c.subscribe(&ch).unwrap();
    connect(&a, &b).await;
    connect(&b, &c).await;
    tokio::time::sleep(QUIET).await;
    a.publish(&ch, b"veto this").unwrap();
    a.publish(&ch, b"fine").unwrap();
    assert_eq!(next_msg(&b).await.1, b"fine");
    let (sender, body, via) = next_msg(&c).await;
    assert_eq!(
        (sender, body.as_slice(), via),
        (a.node_id(), &b"fine"[..], b.node_id())
    );
    assert_quiet(&c).await;
}

#[tokio::test]
async fn keepalive_holds_idle_connections_and_silent_peers_are_closed() {
    let short = |c: &mut NodeConfig| {
        c.keepalive = Duration::from_millis(100);
        c.idle_timeout = Duration::from_millis(400);
    };
    let (a, b) = (node_with(1, short).await, node_with(2, short).await);
    connect(&a, &b).await;
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(a.peers(), vec![b.node_id()], "keepalives kept it open");
    // A raw connection never sends keepalives: B closes it.
    let silent = LocalSigner::from_seed(&[3; 32]);
    let mut raw = z2z::dial(&addr(&b), &silent).await.unwrap();
    let closed = tokio::time::timeout(GUARD, async {
        loop {
            if raw.recv().await.is_err() {
                return;
            }
        }
    })
    .await;
    assert!(closed.is_ok());
    assert_eq!(b.peers(), vec![a.node_id()]);
}
