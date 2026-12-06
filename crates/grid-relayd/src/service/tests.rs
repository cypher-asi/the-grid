//! End to end: the relay's `run` in-process, two hidden z2z nodes reserve
//! on it, dial each other through it and exchange requests.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::oneshot;
use z2z::{Addr, Event, Host, LocalSigner, Node, NodeConfig, NodeId};

use super::*;
use crate::config::RelaydConfig;

const GUARD: Duration = Duration::from_secs(60);
const PROTO: u16 = 7;

fn relay_config(key_file: &Path) -> RelaydConfig {
    RelaydConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        public_host: None,
        log_filter: None,
        key_file: key_file.to_path_buf(),
        max_reservations: Some(4),
        max_circuits: Some(4),
        max_circuit_duration: Duration::from_secs(600),
        max_circuit_bytes: 1 << 20,
    }
}

/// A node with no listener: reachable only through a relay.
async fn hidden(seed: u8) -> Node {
    let mut c = NodeConfig::default();
    c.peers.target_peers = 0;
    Node::start(c, Arc::new(LocalSigner::from_seed(&[seed; 32])))
        .await
        .unwrap()
}

/// Answer one request on `n` with `peer || body`.
async fn answer_one(n: &Node) {
    let fut = async {
        loop {
            if let Event::InboundRequest {
                peer,
                body,
                responder,
                ..
            } = n.next_event().await
            {
                let mut out = peer.as_bytes().to_vec();
                out.extend_from_slice(&body);
                responder.respond(out).await.unwrap();
                return;
            }
        }
    };
    tokio::time::timeout(GUARD, fut).await.unwrap();
}

async fn request(from: &Node, to: &Node, body: &[u8]) {
    let (resp, ()) = tokio::join!(
        from.request(to.node_id(), PROTO, body.to_vec()),
        answer_one(to)
    );
    let resp = resp.unwrap();
    assert_eq!(&resp[..32], from.node_id().as_bytes());
    assert_eq!(&resp[32..], body);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hidden_nodes_talk_through_the_relay_binary() {
    let dir = tempfile::tempdir().unwrap();
    let key_file = dir.path().join("relay").join("keypair");
    let (ready_tx, ready_rx) = oneshot::channel();
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let relay = tokio::spawn(run(relay_config(&key_file), Some(ready_tx), async {
        let _ = stop_rx.await;
    }));
    let relay_addr = tokio::time::timeout(GUARD, ready_rx)
        .await
        .unwrap()
        .unwrap();

    // The relay's identity is the seed in its key file.
    let seed: [u8; 32] = std::fs::read(&key_file).unwrap().try_into().unwrap();
    let relay_id = LocalSigner::from_seed(&seed).node_id();
    let Addr::Direct { node, host, port } = &relay_addr else {
        panic!("relay address is not direct: {relay_addr}");
    };
    assert_eq!(*node, relay_id);
    assert_eq!(*host, Host::Ip("127.0.0.1".parse().unwrap()));
    assert_ne!(*port, 0);

    let (a, b) = (hidden(1).await, hidden(2).await);
    let via_a = a.reserve(&relay_addr).await.unwrap();
    let via_b = b.reserve(&relay_addr).await.unwrap();
    assert_eq!(via_a.node(), a.node_id());
    assert_eq!(via_b.node(), b.node_id());

    // A reaches B through the relay; the connection is to B itself.
    assert_eq!(a.dial(&via_b).await.unwrap(), b.node_id());
    let wait_b = async {
        while !b.peers().contains(&a.node_id()) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(GUARD, wait_b).await.unwrap();
    // Already connected through the relay, B's dial back reuses it.
    assert_eq!(b.dial(&via_a).await.unwrap(), a.node_id());

    request(&a, &b, b"hello through the relay").await;
    request(&b, &a, &[9u8; 40_000]).await;

    stop_tx.send(()).unwrap();
    tokio::time::timeout(GUARD, relay)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn relay_refuses_a_libp2p_key_file() {
    let dir = tempfile::tempdir().unwrap();
    let key_file = dir.path().join("keypair");
    std::fs::write(&key_file, [0x08, 0x01, 0x12, 0x40]).unwrap();
    let err = run(relay_config(&key_file), None, std::future::pending())
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("Delete it and restart"));
}

#[test]
fn printed_address_uses_the_public_host_or_listen_ip() {
    let dir = tempfile::tempdir().unwrap();
    let key_file = dir.path().join("keypair");
    let mut config = relay_config(&key_file);
    config.listen = "0.0.0.0:3691".parse().unwrap();

    // No key file yet: refused, and nothing is created.
    assert!(print_addr_text(&config).is_err());
    assert!(!key_file.exists());

    std::fs::write(&key_file, [3u8; 32]).unwrap();
    let id: NodeId = LocalSigner::from_seed(&[3u8; 32]).node_id();
    let text = print_addr_text(&config).unwrap();
    assert!(text.starts_with(&format!("node id: {id}\n")), "{text}");
    assert!(text.contains("pass --public-host"), "{text}");

    config.public_host = Some(Host::Dns("relay.example.org".into()));
    let text = print_addr_text(&config).unwrap();
    let want = format!("address: z2z://{id}@relay.example.org:3691\n");
    assert!(text.ends_with(&want), "{text}");
    let addr: Addr = want["address: ".len()..].trim().parse().unwrap();
    assert_eq!(addr.node(), id);

    config.public_host = None;
    config.listen = "[2001:db8::1]:4000".parse().unwrap();
    let text = print_addr_text(&config).unwrap();
    assert!(
        text.ends_with(&format!("address: z2z://{id}@[2001:db8::1]:4000\n")),
        "{text}"
    );
}
