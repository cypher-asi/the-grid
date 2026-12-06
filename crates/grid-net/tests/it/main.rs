//! grid-net integration tests over loopback TCP.

mod connectivity;
mod gossip;
mod ids;
mod large;
mod malformed;

use std::net::SocketAddr;
use std::time::Duration;

use grid_core::{
    DirectMessageAck, SectorAppendResult, SectorBatchAppendResponse, SectorLogLengthResponse,
    SectorRequest, SectorResponse,
};
use grid_net::{Addr, NetworkConfig, NetworkEvent, NetworkService, NodeKey, ZodeId};
use tokio::task::JoinHandle;

/// Guard against hangs only.
pub const GUARD: Duration = Duration::from_secs(30);

pub fn loopback() -> Vec<SocketAddr> {
    vec!["127.0.0.1:0".parse().unwrap()]
}

/// A test configuration: loopback listener, fixed key, no automatic dialing.
pub fn config(seed: u8) -> NetworkConfig {
    NetworkConfig::new(loopback())
        .with_key(NodeKey::from_seed(&[seed; 32]))
        .with_allow_private_addrs(true)
        .with_target_peers(0)
}

pub async fn service(seed: u8) -> NetworkService {
    NetworkService::new(config(seed)).await.unwrap()
}

pub fn addr(svc: &NetworkService) -> Addr {
    svc.listen_addresses()[0].clone()
}

/// Pull events until `pick` returns something; other events are dropped.
pub async fn wait_for<T>(
    svc: &mut NetworkService,
    mut pick: impl FnMut(NetworkEvent) -> Option<T>,
) -> T {
    let fut = async {
        loop {
            if let Some(t) = pick(svc.next_event().await.expect("service open")) {
                return t;
            }
        }
    };
    tokio::time::timeout(GUARD, fut).await.expect("event")
}

pub async fn connected(svc: &mut NetworkService, want: ZodeId) {
    wait_for(svc, |e| {
        matches!(e, NetworkEvent::PeerConnected { peer, .. } if peer == want).then_some(())
    })
    .await;
}

/// `a` dials `b`; waits until both report the connection.
pub async fn connect(a: &mut NetworkService, b: &mut NetworkService) {
    let (a_id, b_id) = (*a.local_zode_id(), *b.local_zode_id());
    a.dial(addr(b)).unwrap();
    connected(a, b_id).await;
    connected(b, a_id).await;
}

/// The answer the responder gives to a sector request.
pub fn answer(request: &SectorRequest) -> SectorResponse {
    match request {
        SectorRequest::BatchAppend(b) => SectorResponse::BatchAppend(SectorBatchAppendResponse {
            results: (0..b.entries.len() as u64)
                .map(|i| SectorAppendResult {
                    ok: true,
                    index: Some(i),
                    error_code: None,
                })
                .collect(),
        }),
        _ => SectorResponse::LogLength(SectorLogLengthResponse {
            length: 42,
            error_code: None,
        }),
    }
}

/// Drive `svc` in the background, answering every sector request with
/// [`answer`] and acknowledging every direct message.
pub fn spawn_responder(mut svc: NetworkService) -> JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(ev) = svc.next_event().await {
            match ev {
                NetworkEvent::IncomingSectorRequest {
                    request, channel, ..
                } => {
                    let resp = answer(&request);
                    svc.send_sector_response(channel, resp).unwrap();
                }
                NetworkEvent::IncomingDirectMessage { channel, .. } => {
                    svc.send_direct_ack(channel, DirectMessageAck { ok: true })
                        .unwrap();
                }
                _ => {}
            }
        }
    })
}
