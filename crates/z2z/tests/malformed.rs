//! Malformed input to a z2z node never takes it down (p6-gates; the
//! regression form of the `node_*` and `handshake_*` fuzz targets in
//! `fuzz/`).
//!
//! An attacker with a valid identity holds a raw authenticated connection to
//! node N and sends malformed messages on every protocol. N may drop the
//! connection, but it never delivers anything from them, and an honest peer
//! H keeps getting answers from N throughout. Unauthenticated garbage in
//! place of a handshake fails promptly on both handshake sides.

use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use z2z::{
    dial, Addr, Channel, Event, LocalSigner, Node, NodeConfig, PeersConfig, Signer, TcpConfig,
    PROTO_CHANNEL, PROTO_CONTROL, PROTO_PEERS, PROTO_RELAY, PROTO_REQRES,
};

const GUARD: Duration = Duration::from_secs(30);

async fn node(seed: u8) -> Arc<Node> {
    let config = NodeConfig {
        listen: vec!["127.0.0.1:0".parse().unwrap()],
        // One attacker connection per message, all from 127.0.0.1.
        tcp: TcpConfig {
            handshakes_per_ip: 1000,
            ..TcpConfig::default()
        },
        peers: PeersConfig {
            target_peers: 0,
            allow_private_addrs: true,
            ..PeersConfig::default()
        },
        ..NodeConfig::default()
    };
    let signer = Arc::new(LocalSigner::from_seed(&[seed; 32]));
    Arc::new(Node::start(config, signer).await.unwrap())
}

/// Messages that must not crash or confuse a node, per protocol.
fn malformed(attacker: &LocalSigner, channel: &Channel) -> Vec<(u16, Vec<u8>)> {
    let mut envelope = vec![0u8, z2z::SUITE_V1];
    envelope.extend_from_slice(channel.id().as_bytes());
    envelope.push(channel.mode() as u8);
    envelope.extend_from_slice(attacker.node_id().as_bytes());
    envelope.extend_from_slice(&u64::MAX.to_be_bytes());
    envelope.extend_from_slice(&3u32.to_be_bytes());
    envelope.extend_from_slice(b"abc");
    envelope.extend_from_slice(&vec![0u8; z2z::identity::SIGNATURE_LEN]);
    let mut overlong = envelope.clone();
    overlong[1 + 1 + 32 + 1 + 32 + 8..][..4].copy_from_slice(&u32::MAX.to_be_bytes());
    vec![
        (PROTO_CONTROL, vec![]),
        (PROTO_CONTROL, vec![0xff, 1, 2, 3]),
        (PROTO_REQRES, vec![]),
        (PROTO_REQRES, vec![9; 11]),
        (
            PROTO_REQRES,
            [vec![2], 5u64.to_be_bytes().to_vec(), vec![0, 1, 7, 7]].concat(),
        ),
        (PROTO_CHANNEL, vec![]),
        (PROTO_CHANNEL, vec![0, 2, 3]),
        (PROTO_CHANNEL, envelope),
        (PROTO_CHANNEL, overlong),
        (PROTO_CHANNEL, vec![1; 100]),
        (
            PROTO_CHANNEL,
            [vec![1], attacker.verifying_key()[..100].to_vec()].concat(),
        ),
        (PROTO_CHANNEL, vec![2; 33]),
        (PROTO_CHANNEL, vec![7]),
        (PROTO_PEERS, vec![]),
        (PROTO_PEERS, vec![2, 1, 0xff, 0xff]),
        (PROTO_PEERS, vec![2, 0]),
        (PROTO_PEERS, vec![1, 1, 1]),
        (PROTO_RELAY, vec![]),
        (PROTO_RELAY, vec![0x04, 1, 2]),
        (
            PROTO_RELAY,
            [vec![0x08], 1u64.to_be_bytes().to_vec()].concat(),
        ),
        (PROTO_RELAY, vec![0x0b; 40]),
        (0x7777, vec![1, 2, 3]),
    ]
}

#[tokio::test]
async fn malformed_messages_on_every_protocol_leave_the_node_serving() {
    let n = node(41).await;
    let h = node(42).await;
    let channel = Channel::public("malformed");
    n.subscribe(&channel).unwrap();
    let n_addr: Addr = n.local_addrs()[0].clone();
    h.dial(&n_addr).await.unwrap();
    let attacker = LocalSigner::from_seed(&[43; 32]);

    // N answers H's requests (echo) and reports any channel message.
    let (tx, mut delivered) = tokio::sync::mpsc::unbounded_channel();
    let events = Arc::clone(&n);
    tokio::spawn(async move {
        loop {
            match events.next_event().await {
                Event::InboundRequest {
                    body, responder, ..
                } => {
                    let _ = responder.respond(body).await;
                }
                Event::ChannelMessage { sender, .. } => {
                    let _ = tx.send(sender);
                }
                _ => {}
            }
        }
    });
    let drain_h = Arc::clone(&h);
    tokio::spawn(async move {
        loop {
            let _ = drain_h.next_event().await;
        }
    });

    let messages = malformed(&attacker, &channel);
    let total = messages.len();
    let work = async {
        let mut sent = 0;
        for (i, (protocol, body)) in messages.into_iter().enumerate() {
            // A fresh connection per message: N may close it on any of them.
            if let Ok(mut conn) = dial(&n_addr, &attacker).await {
                if conn.send(protocol, &body).await.is_ok() {
                    sent += 1;
                }
                // Give N a moment to process it before checking on H.
                let _ = tokio::time::timeout(Duration::from_millis(50), conn.recv()).await;
            }
            let echo = h
                .request(n.node_id(), 1, vec![i as u8])
                .await
                .unwrap_or_else(|e| {
                    panic!("N stopped serving after message {i} ({protocol}): {e}")
                });
            assert_eq!(echo, vec![i as u8]);
        }
        sent
    };
    let sent = tokio::time::timeout(GUARD, work).await.expect("hung");
    assert_eq!(
        sent, total,
        "the attacker could not connect for every message"
    );
    assert!(
        delivered.try_recv().is_err(),
        "a malformed envelope was delivered"
    );
}

#[tokio::test]
async fn handshake_garbage_fails_promptly_on_both_sides() {
    let signer = LocalSigner::from_seed(&[44; 32]);
    let inputs: Vec<Vec<u8>> = vec![
        vec![],
        vec![0, 0, 0],
        vec![0xff; 4],
        [vec![0, 0, 0x06, 0x41], vec![1; 0x641]].concat(),
        [vec![0, 0, 0x40, 0x00], vec![0; 0x4000]].concat(),
        (0..20_000u32).map(|i| i as u8).collect(),
    ];
    for input in inputs {
        for responder in [true, false] {
            let (mut ours, mut theirs) = tokio::io::duplex(1 << 20);
            let feed = async {
                let _ = theirs.write_all(&input).await;
                let _ = theirs.shutdown().await;
                theirs
            };
            let run = async {
                if responder {
                    z2z::respond(&mut ours, &signer).await.map(|_| ())
                } else {
                    z2z::initiate(&mut ours, &signer, signer.node_id())
                        .await
                        .map(|_| ())
                }
            };
            let (_theirs, result) =
                tokio::join!(feed, tokio::time::timeout(Duration::from_secs(2), run));
            let result = result.expect("handshake did not fail promptly at the end of input");
            assert!(result.is_err(), "garbage completed a handshake");
        }
    }
}
