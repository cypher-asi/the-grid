//! A request body of ten 330 KiB entries (the size of a batch of proved
//! entries) goes through directly and via a relay.

use std::sync::Arc;

use grid_core::{
    ChannelMode, ProgramId, SectorBatchAppendEntry, SectorBatchAppendRequest, SectorId,
    SectorRequest, SectorResponse,
};
use grid_net::{Addr, NetworkConfig, NetworkEvent, NetworkService, NodeKey, ZodeId};
use z2z::{LocalSigner, Node, NodeConfig, PeersConfig, RelayConfig, RelayServerConfig};

use crate::{connect, connected, loopback, service, spawn_responder, wait_for};

const ENTRY_BYTES: usize = 330 * 1024;

fn batch(entries: usize) -> SectorRequest {
    SectorRequest::BatchAppend(SectorBatchAppendRequest {
        program_id: ProgramId::from([1u8; 32]),
        entries: (0..entries)
            .map(|i| SectorBatchAppendEntry {
                sector_id: SectorId::from_bytes(vec![i as u8; 32]),
                entry: vec![i as u8; ENTRY_BYTES],
                shape_proof: None,
                mode: ChannelMode::Encrypted,
                writer: None,
            })
            .collect(),
    })
}

/// Send a batch of `entries` to `peer`; the number of ok results, or the
/// failure.
async fn send_batch(
    svc: &mut NetworkService,
    peer: ZodeId,
    entries: usize,
) -> Result<usize, String> {
    let id = svc.send_sector_request(&peer, batch(entries));
    wait_for(svc, |e| match e {
        NetworkEvent::SectorRequestResult {
            request_id,
            response,
            ..
        } if request_id == id => match *response {
            SectorResponse::BatchAppend(r) => Some(Ok(r.results.iter().filter(|r| r.ok).count())),
            other => Some(Err(format!("unexpected {other:?}"))),
        },
        NetworkEvent::SectorOutboundFailure {
            request_id, error, ..
        } if request_id == id => Some(Err(error)),
        _ => None,
    })
    .await
}

#[tokio::test]
async fn ten_proved_entries_fit_in_one_request() {
    let encoded = grid_core::encode_canonical(&batch(10)).unwrap();
    assert!(encoded.len() > 10 * ENTRY_BYTES);
    assert!(encoded.len() <= grid_net::MAX_REQRES_BODY);

    let mut a = service(30).await;
    let mut b = service(31).await;
    connect(&mut a, &mut b).await;
    let b_id = *b.local_zode_id();
    let _responder = spawn_responder(b);

    assert_eq!(send_batch(&mut a, b_id, 10).await, Ok(10));
    // Over the z2z body limit: fails locally, the connection survives.
    assert!(send_batch(&mut a, b_id, 13).await.is_err());
    assert_eq!(send_batch(&mut a, b_id, 1).await, Ok(1));
}

/// A plain z2z relay server on loopback, drained in the background.
async fn relay() -> Addr {
    let config = NodeConfig {
        listen: loopback(),
        peers: PeersConfig {
            target_peers: 0,
            ..PeersConfig::default()
        },
        relay: RelayConfig {
            server: Some(RelayServerConfig::default()),
            ..RelayConfig::default()
        },
        ..NodeConfig::default()
    };
    let signer = Arc::new(LocalSigner::from_seed(&[99; 32]));
    let node = Arc::new(Node::start(config, signer).await.unwrap());
    let addr = node.local_addrs()[0].clone();
    tokio::spawn(async move {
        loop {
            let _ = node.next_event().await;
        }
    });
    addr
}

#[tokio::test]
async fn ten_proved_entries_go_through_a_relay() {
    let relay_addr = relay().await;
    // B has no listener: it is reachable only through the relay.
    let hidden = NetworkConfig::new(Vec::new())
        .with_key(NodeKey::from_seed(&[32; 32]))
        .with_relays(vec![relay_addr.clone()])
        .with_allow_private_addrs(true)
        .with_target_peers(0);
    let mut b = NetworkService::new(hidden).await.unwrap();
    let relayed = wait_for(&mut b, |e| match e {
        NetworkEvent::RelayReserved { addr } => Some(addr),
        _ => None,
    })
    .await;
    assert!(matches!(&relayed, Addr::Relayed { target, relay, .. }
        if target == b.local_zode_id() && *relay == relay_addr.node()));
    assert!(b.listen_addresses().contains(&relayed));
    let b_id = *b.local_zode_id();
    let _responder = spawn_responder(b);

    let mut a = service(33).await;
    a.dial(relayed).unwrap();
    connected(&mut a, b_id).await;
    assert_eq!(send_batch(&mut a, b_id, 10).await, Ok(10));
}

#[tokio::test]
async fn unreachable_relay_is_reported() {
    let relay_addr: Addr = {
        let key = NodeKey::from_seed(&[40; 32]);
        grid_net::parse_addr(&format!("z2z://{}@127.0.0.1:1", key.node_id())).unwrap()
    };
    let config = NetworkConfig::new(Vec::new()).with_relays(vec![relay_addr.clone()]);
    let mut svc = NetworkService::new(config).await.unwrap();
    let relay = wait_for(&mut svc, |e| match e {
        NetworkEvent::RelayFailed { relay, .. } => Some(relay),
        _ => None,
    })
    .await;
    assert_eq!(relay, relay_addr);
}
