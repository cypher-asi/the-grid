//! A gossip append with an invalid writer signature, published into the
//! program topic by a third node, is neither stored by the receiving zode
//! nor forwarded by it.
//!
//! Topology: forger F and observer O are plain z2z nodes, each connected
//! only to zode B. O subscribes to the program topic, so anything B
//! forwards from F reaches O. Messages from F to B share one connection
//! and are handled in order, and so are B's forwards to O, so once a valid
//! control message F published after the forged one has been stored on B
//! and forwarded to O, the forged one has been processed by B.

use std::sync::Arc;

use grid_net::ZodeId;
use grid_storage::SectorStore;
use tokio::sync::mpsc;
use z2z::{Channel, Event, LocalSigner, Node, NodeConfig, PeersConfig};
use zode::{GossipAppendResult, LogEvent};

use crate::{eventually, interlink_pid, writer_key, Append, TestZode};

/// A plain z2z node with no listener and no policy, connected to `addr`.
async fn plain_node(seed: u8, addr: &z2z::Addr) -> Arc<Node> {
    let config = NodeConfig {
        peers: PeersConfig {
            target_peers: 0,
            allow_private_addrs: true,
            ..PeersConfig::default()
        },
        ..NodeConfig::default()
    };
    let signer = Arc::new(LocalSigner::from_seed(&[seed; 32]));
    let node = Arc::new(Node::start(config, signer).await.unwrap());
    node.dial(addr).await.unwrap();
    node
}

/// Received channel messages: (sender, delivering peer, body).
type Received = (ZodeId, ZodeId, Vec<u8>);

/// Drain `node`'s events; channel messages on `channel` go to the receiver.
fn collect(node: Arc<Node>, channel: Channel) -> mpsc::UnboundedReceiver<Received> {
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            if let Event::ChannelMessage {
                channel: id,
                sender,
                body,
                via,
            } = node.next_event().await
            {
                if id == channel.id() {
                    let _ = tx.send((sender, via, body));
                }
            }
        }
    });
    rx
}

fn drain(node: Arc<Node>) {
    tokio::spawn(async move {
        loop {
            let _ = node.next_event().await;
        }
    });
}

/// Move everything received so far into `seen`.
fn pull(rx: &mut mpsc::UnboundedReceiver<Received>, seen: &mut Vec<Received>) {
    while let Ok(m) = rx.try_recv() {
        seen.push(m);
    }
}

/// A public Interlink append signed over one message but carrying another
/// (schema-valid) one: the writer signature does not verify.
fn forged() -> Append {
    let key = writer_key(6);
    let signed = Append::interlink_public(&key, "what the writer signed", 6_000);
    let other = Append::interlink_public(&key, "what the forger sends", 6_000);
    assert_eq!(signed.sector_id, other.sector_id);
    let forged = Append {
        entry: other.entry,
        ..signed
    };
    assert!(grid_crypto::verify_append(
        &forged.writer,
        &forged.program_id,
        &forged.sector_id,
        forged.mode,
        &forged.entry
    )
    .is_err());
    forged
}

#[tokio::test(flavor = "multi_thread")]
async fn forged_gossip_is_neither_stored_nor_forwarded() {
    let b = TestZode::listening(31).await;
    let b_addr = b.direct_addr().await;
    let topic = grid_core::program_topic(&interlink_pid());
    let channel = Channel::public(&topic);

    let observer = plain_node(32, &b_addr).await;
    observer.subscribe(&channel).unwrap();
    let mut observed = collect(Arc::clone(&observer), channel.clone());
    let forger = plain_node(33, &b_addr).await;
    drain(Arc::clone(&forger));
    let f_id = forger.node_id();
    b.wait_connected(&f_id).await;
    b.wait_connected(&observer.node_id()).await;

    // Warm up: F publishes a valid append (again, bounded, until F knows
    // B's subscription and B knows O's) until B stores it and O gets it.
    let warmup = Append::interlink_public(&writer_key(5), "warm-up", 5_000);
    let mut seen = Vec::new();
    let mut tick = 0u32;
    eventually("the warm-up append on B and O", || {
        tick += 1;
        if tick % 10 == 1 {
            forger.publish(&channel, &warmup.gossip_bytes()).unwrap();
        }
        pull(&mut observed, &mut seen);
        let forwarded = seen
            .iter()
            .any(|(_, _, body)| *body == warmup.gossip_bytes());
        let stored = b.stored(&warmup).is_some();
        async move { (forwarded && stored).then_some(()) }
    })
    .await;

    let mut events = b.zode.subscribe_events();
    let forged = forged();
    let control = Append::interlink_public(&writer_key(5), "control", 7_000);
    assert_eq!(forger.publish(&channel, &forged.gossip_bytes()).unwrap(), 1);
    assert_eq!(
        forger.publish(&channel, &control.gossip_bytes()).unwrap(),
        1
    );

    eventually("the control append on B and O", || {
        pull(&mut observed, &mut seen);
        let forwarded = seen.iter().any(|(sender, via, body)| {
            *body == control.gossip_bytes() && *sender == f_id && *via == b.id()
        });
        let stored = b.stored(&control).is_some();
        async move { (forwarded && stored).then_some(()) }
    })
    .await;
    pull(&mut observed, &mut seen);

    // Not forwarded.
    assert!(
        !seen
            .iter()
            .any(|(_, _, body)| *body == forged.gossip_bytes()),
        "B forwarded the forged append"
    );
    // Not stored.
    assert_eq!(b.stored(&forged), None, "B stored the forged append");
    assert_eq!(
        b.zode
            .storage()
            .log_length(&forged.program_id, &forged.sector_id)
            .unwrap(),
        0
    );
    // Not delivered to the zode's gossip handling either (the z2z policy
    // hook dropped it): only the control append was processed.
    let mut processed: Vec<(String, GossipAppendResult)> = Vec::new();
    eventually("the control append event", || {
        while let Ok(ev) = events.try_recv() {
            if let LogEvent::GossipSectorReceived {
                sector_id, result, ..
            } = ev
            {
                processed.push((sector_id, result));
            }
        }
        let hex = control.sector_id.to_hex();
        let done = processed.iter().any(|(s, _)| *s == hex);
        async move { done.then_some(()) }
    })
    .await;
    let forged_hex = forged.sector_id.to_hex();
    assert!(
        !processed.iter().any(|(s, _)| *s == forged_hex),
        "forged append reached the zode: {processed:?}"
    );

    // One invalid message is a strike, not a ban: F stays connected.
    assert!(b.is_connected(&f_id));
    b.shutdown().await;
}
