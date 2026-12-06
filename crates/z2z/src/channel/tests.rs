//! Adversarial channel tests: a raw z2z connection (the attacker) sends
//! crafted envelopes to node B, which forwards accepted messages to C.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use super::envelope::{seal, sender_key_message, Draft};
use super::*;
use crate::clock::{Clock, SystemClock};
use crate::identity::{LocalSigner, Signer, SIGNATURE_LEN};
use crate::node::{Event, NodeConfig};
use crate::tcp::{dial_with, Connection};
use crate::PROTO_CHANNEL;

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const GUARD: Duration = Duration::from_secs(30);
const QUIET: Duration = Duration::from_millis(500);
const MIN: u64 = 60_000;

fn config() -> NodeConfig {
    let mut c = NodeConfig {
        listen: vec![SocketAddr::new(LOOPBACK, 0)],
        ..NodeConfig::default()
    };
    c.tcp.handshakes_per_ip = 1000;
    c
}

async fn node(seed: u8) -> Node {
    let signer = Arc::new(LocalSigner::from_seed(&[seed; 32]));
    Node::start(config(), signer).await.unwrap()
}

async fn next_msg(n: &Node) -> (NodeId, Vec<u8>, NodeId) {
    let fut = async {
        loop {
            if let Event::ChannelMessage {
                sender, body, via, ..
            } = n.next_event().await
            {
                return (sender, body, via);
            }
        }
    };
    tokio::time::timeout(GUARD, fut)
        .await
        .expect("channel message")
}

async fn assert_quiet(n: &Node) {
    let res = tokio::time::timeout(QUIET, next_msg(n)).await;
    assert!(res.is_err(), "unexpected message {res:?}");
}

/// B (subscribed) with C (subscribed) dialed into it, and an attacker
/// connection from `m` to B.
struct Net {
    b: Node,
    c: Node,
    m: Connection,
    ch: Channel,
}

async fn net(m: &LocalSigner) -> Net {
    let ch = Channel::public("news");
    let (b, c) = (node(2).await, node(3).await);
    b.subscribe(&ch).unwrap();
    c.subscribe(&ch).unwrap();
    let b_addr = b.local_addrs()[0].clone();
    c.dial(&b_addr).await.unwrap();
    let m = dial_with(&b_addr, m, &config().tcp).await.unwrap();
    tokio::time::sleep(QUIET).await;
    Net { b, c, m, ch }
}

fn now() -> u64 {
    SystemClock.now_ms()
}

/// An envelope message claiming `sender`, signed by `signer`.
fn envelope(
    signer: &LocalSigner,
    sender: NodeId,
    id: ChannelId,
    mode: Mode,
    ts: u64,
    body: &[u8],
) -> Vec<u8> {
    let d = Draft {
        channel: id,
        mode: mode as u8,
        sender,
        timestamp_ms: ts,
        body,
    };
    seal(signer, &d).unwrap().0
}

fn valid(s: &LocalSigner, ch: &Channel, body: &[u8]) -> Vec<u8> {
    envelope(s, s.node_id(), ch.id(), ch.mode(), now(), body)
}

async fn send(m: &mut Connection, msg: &[u8]) {
    m.send(PROTO_CHANNEL, msg).await.unwrap();
}

#[tokio::test]
async fn bad_messages_are_neither_delivered_nor_forwarded() {
    let ms = LocalSigner::from_seed(&[9; 32]);
    let (x, y) = (
        LocalSigner::from_seed(&[10; 32]),
        LocalSigner::from_seed(&[11; 32]),
    );
    let Net { b, c, mut m, ch } = net(&ms).await;
    let me = ms.node_id();
    let id = ch.id();

    // Unsigned: the signature is zeroed.
    let mut unsigned = valid(&ms, &ch, b"unsigned");
    let at = unsigned.len() - SIGNATURE_LEN;
    unsigned[at..].fill(0);
    send(&mut m, &unsigned).await;
    // Forged: claims X (whose key B learns) but is signed by M.
    send(&mut m, &sender_key_message(&x.verifying_key())).await;
    send(
        &mut m,
        &envelope(&ms, x.node_id(), id, ch.mode(), now(), b"forged"),
    )
    .await;
    // Unknown sender: Y's key was never sent.
    send(&mut m, &valid(&y, &ch, b"unknown")).await;
    // Stale and future timestamps.
    send(
        &mut m,
        &envelope(&ms, me, id, ch.mode(), now() - 6 * MIN, b"stale"),
    )
    .await;
    send(
        &mut m,
        &envelope(&ms, me, id, ch.mode(), now() + 6 * MIN, b"future"),
    )
    .await;
    // Wrong mode for the channel id, and a channel B is not subscribed to.
    send(
        &mut m,
        &envelope(&ms, me, id, Mode::Encrypted, now(), b"mode"),
    )
    .await;
    send(
        &mut m,
        &valid(&ms, &Channel::public("other"), b"unsubscribed"),
    )
    .await;
    // A valid message, replayed.
    let once = valid(&ms, &ch, b"once");
    send(&mut m, &once).await;
    send(&mut m, &once).await;
    // A valid message from X relayed by M (X's key is cached), then the end.
    send(&mut m, &valid(&x, &ch, b"relayed")).await;
    send(&mut m, &valid(&ms, &ch, b"end")).await;

    for n in [&b, &c] {
        let expect = [(me, &b"once"[..]), (x.node_id(), b"relayed"), (me, b"end")];
        for (sender, body) in expect {
            let got = next_msg(n).await;
            assert_eq!((got.0, got.1.as_slice()), (sender, body));
        }
        assert_quiet(n).await;
    }
    // Seven strikes: still connected.
    assert!(b.peers().contains(&me));
    send(&mut m, &once).await;
    assert_quiet(&c).await;
}

#[tokio::test]
async fn flooding_peer_is_disconnected_and_banned() {
    let ms = LocalSigner::from_seed(&[9; 32]);
    let Net { b, c, mut m, ch } = net(&ms).await;
    let me = ms.node_id();
    let mut bad = valid(&ms, &ch, b"flood");
    let at = bad.len() - SIGNATURE_LEN;
    bad[at..].fill(0);
    for _ in 0..20 {
        // Writes may fail once B has closed the connection.
        let _ = m.send(PROTO_CHANNEL, &bad).await;
    }
    let closed = tokio::time::timeout(GUARD, async {
        loop {
            if m.recv().await.is_err() {
                return;
            }
        }
    })
    .await;
    assert!(closed.is_ok(), "attacker connection closed");
    assert!(!b.peers().contains(&me));
    assert!(b.shared.is_banned(&me, None));
    assert!(
        b.shared.is_banned(&c.node_id(), Some(LOOPBACK)),
        "IP banned"
    );

    // Honest traffic still flows over the existing connection.
    c.publish(&ch, b"honest").unwrap();
    assert_eq!(next_msg(&b).await.1, b"honest");

    // The attacker cannot come back: its new connection is dropped.
    let b_addr = b.local_addrs()[0].clone();
    let mut again = dial_with(&b_addr, &ms, &config().tcp).await.unwrap();
    let res = tokio::time::timeout(GUARD, again.recv()).await.unwrap();
    assert!(res.is_err());
    assert!(!b.peers().contains(&me));
    let res = b
        .dial(&crate::Addr::Direct {
            node: me,
            host: crate::Host::Ip(LOOPBACK),
            port: 1,
        })
        .await;
    assert!(matches!(res, Err(Error::Banned(_))), "{res:?}");
}
