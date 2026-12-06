//! Peer exchange over loopback TCP: a node learns peers through another and
//! dials them from its store.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use z2z::{Event, LocalSigner, Node, NodeConfig, NodeId};

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const GUARD: Duration = Duration::from_secs(30);

async fn node(seed: u8, allow_private: bool, target: usize) -> Arc<Node> {
    let mut c = NodeConfig {
        listen: vec![SocketAddr::new(LOOPBACK, 0)],
        ..NodeConfig::default()
    };
    c.tcp.handshakes_per_ip = 1000;
    c.peers.allow_private_addrs = allow_private;
    c.peers.target_peers = target;
    c.peers.maintain_interval = Duration::from_millis(100);
    let signer = Arc::new(LocalSigner::from_seed(&[seed; 32]));
    Arc::new(Node::start(c, signer).await.unwrap())
}

async fn wait_connected(n: &Node, want: NodeId) {
    let fut = async {
        loop {
            if let Event::PeerConnected { peer, .. } = n.next_event().await {
                if peer == want {
                    return;
                }
            }
        }
    };
    tokio::time::timeout(GUARD, fut)
        .await
        .expect("PeerConnected");
}

async fn wait_known(n: &Node, want: NodeId) {
    let fut = async {
        while !n.known_peers().iter().any(|r| r.node_id() == want) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(GUARD, fut)
        .await
        .expect("record learned");
}

#[tokio::test]
async fn c_learns_a_through_b_and_dials_it() {
    let a = node(1, true, 0).await;
    let b = node(2, true, 0).await;
    let c = node(3, true, 4).await;
    a.dial(&b.local_addrs()[0]).await.unwrap();
    wait_known(&b, a.node_id()).await;
    c.dial(&b.local_addrs()[0]).await.unwrap();
    wait_known(&c, a.node_id()).await;
    // The record C holds is A's own, signed by A.
    let rec = c
        .known_peers()
        .into_iter()
        .find(|r| r.node_id() == a.node_id())
        .unwrap();
    assert_eq!(rec, a.local_record());
    wait_connected(&a, c.node_id()).await;
    assert!(c.peers().contains(&a.node_id()));
}

#[tokio::test]
async fn loopback_records_from_peers_are_not_dialed_by_default() {
    let a = node(11, true, 0).await;
    let b = node(12, true, 0).await;
    let c = node(13, false, 4).await;
    a.dial(&b.local_addrs()[0]).await.unwrap();
    wait_known(&b, a.node_id()).await;
    c.dial(&b.local_addrs()[0]).await.unwrap();
    wait_known(&c, a.node_id()).await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(!c.peers().contains(&a.node_id()));
}

#[tokio::test]
async fn request_peers_fetches_records_learned_later() {
    let a = node(21, true, 0).await;
    let b = node(22, true, 0).await;
    let d = node(24, true, 0).await;
    a.dial(&b.local_addrs()[0]).await.unwrap();
    wait_known(&a, b.node_id()).await;
    assert!(!a.known_peers().iter().any(|r| r.node_id() == d.node_id()));
    d.dial(&b.local_addrs()[0]).await.unwrap();
    wait_known(&b, d.node_id()).await;
    a.request_peers(&b.node_id()).unwrap();
    wait_known(&a, d.node_id()).await;
}

#[tokio::test]
async fn bootstrap_list_is_dialed() {
    let a = node(31, true, 0).await;
    let mut c = NodeConfig {
        listen: vec![SocketAddr::new(LOOPBACK, 0)],
        ..NodeConfig::default()
    };
    c.peers.bootstrap = vec![a.local_addrs()[0].clone()];
    c.peers.maintain_interval = Duration::from_millis(100);
    let b = Node::start(c, Arc::new(LocalSigner::from_seed(&[32; 32])))
        .await
        .unwrap();
    wait_connected(&a, b.node_id()).await;
}
