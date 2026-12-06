//! Malformed sector and direct-message requests (p6-gates; the regression
//! form of the `cbor_*` fuzz targets in `fuzz/`).
//!
//! A peer sends a `NetworkService` bodies that are not the canonical CBOR of
//! a `SectorRequest` / `DirectMessage` (junk, trailing bytes, non-minimal
//! integers, indefinite lengths, unknown variants) and requests on unknown
//! protocols. Each is answered with an error response and never surfaces as
//! an event; a valid request afterwards still does.

use std::sync::Arc;
use std::time::Duration;

use grid_core::{DirectMessage, ProgramId, SectorId, SectorLogLengthRequest, SectorRequest};
use grid_net::{NetworkEvent, PROTOCOL_DIRECT, PROTOCOL_SECTOR};
use z2z::{Error, LocalSigner, Node, NodeConfig, PeersConfig, Refusal};

use crate::{addr, service, GUARD};

fn log_length() -> SectorRequest {
    SectorRequest::LogLength(SectorLogLengthRequest {
        program_id: ProgramId::from([3; 32]),
        sector_id: SectorId::from_bytes(vec![4; 32]),
    })
}

/// Bodies that are not exactly one canonical encoding of `valid`'s type.
fn non_canonical(valid: &[u8]) -> Vec<Vec<u8>> {
    let mut trailing = valid.to_vec();
    trailing.push(0);
    let mut truncated = valid.to_vec();
    truncated.pop();
    let mut indefinite = valid.to_vec();
    // A definite-length map header (0xa0..=0xb7) made indefinite.
    if let Some(b) = indefinite.iter_mut().find(|b| (0xa1..=0xb7).contains(*b)) {
        *b = 0xbf;
    }
    vec![
        Vec::new(),
        b"junk".to_vec(),
        vec![0xff; 64],
        trailing,
        truncated,
        indefinite,
        // A map with a non-minimal (two-byte) length header for one entry.
        [vec![0xb8, 0x01], valid[1..].to_vec()].concat(),
        // An unknown enum variant.
        grid_core::encode_canonical(&std::collections::BTreeMap::from([("KvNuke", 1u8)])).unwrap(),
        // Deep nesting.
        vec![0x81; 10_000],
    ]
}

#[tokio::test]
async fn malformed_requests_are_refused_and_never_surface() {
    let mut svc = service(60).await;
    let target = *svc.local_zode_id();
    let config = NodeConfig {
        peers: PeersConfig {
            target_peers: 0,
            allow_private_addrs: true,
            ..PeersConfig::default()
        },
        ..NodeConfig::default()
    };
    let peer = Arc::new(
        Node::start(config, Arc::new(LocalSigner::from_seed(&[61; 32])))
            .await
            .unwrap(),
    );
    peer.dial(&addr(&svc)).await.unwrap();

    let valid_sector = grid_core::encode_canonical(&log_length()).unwrap();
    let valid_direct = grid_core::encode_canonical(&DirectMessage {
        topic: "t".into(),
        payload: vec![1, 2, 3],
    })
    .unwrap();
    let mut bad: Vec<(u16, Vec<u8>)> = Vec::new();
    bad.extend(
        non_canonical(&valid_sector)
            .into_iter()
            .map(|b| (PROTOCOL_SECTOR, b)),
    );
    bad.extend(
        non_canonical(&valid_direct)
            .into_iter()
            .map(|b| (PROTOCOL_DIRECT, b)),
    );
    bad.push((PROTOCOL_DIRECT, valid_sector.clone()));
    bad.push((PROTOCOL_SECTOR, valid_direct.clone()));
    bad.push((0x0999, valid_sector.clone()));
    for (_, body) in &bad[..bad.len() - 3] {
        assert!(body != &valid_sector && body != &valid_direct);
    }

    // The service runs in the background and reports every request event.
    let (tx, mut seen) = tokio::sync::mpsc::unbounded_channel();
    let driver = tokio::spawn(async move {
        while let Some(ev) = svc.next_event().await {
            match ev {
                NetworkEvent::IncomingSectorRequest {
                    request, channel, ..
                } => {
                    let _ = tx.send(format!("sector {request:?}"));
                    let resp = crate::answer(&request);
                    svc.send_sector_response(channel, resp).unwrap();
                }
                NetworkEvent::IncomingDirectMessage { message, .. } => {
                    let _ = tx.send(format!("direct {message:?}"));
                }
                _ => {}
            }
        }
    });

    let work = async {
        for (protocol, body) in &bad {
            let res = peer
                .request_with_timeout(target, *protocol, body.clone(), Duration::from_secs(5))
                .await;
            assert!(
                matches!(res, Err(Error::Refused(Refusal::Declined))),
                "protocol {protocol:#x}, {} bytes: {res:?}",
                body.len()
            );
        }
        // A valid request still goes through.
        let resp = peer
            .request(target, PROTOCOL_SECTOR, valid_sector.clone())
            .await
            .unwrap();
        let resp: grid_core::SectorResponse = grid_core::decode_canonical(&resp).unwrap();
        assert_eq!(resp, crate::answer(&log_length()));
    };
    tokio::time::timeout(GUARD, work).await.expect("hung");
    let events: Vec<String> = std::iter::from_fn(|| seen.try_recv().ok()).collect();
    assert_eq!(
        events.len(),
        1,
        "only the valid request surfaces: {events:?}"
    );
    driver.abort();
}
