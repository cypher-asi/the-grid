//! Connections, sector requests and direct messages.

use grid_core::{
    DirectMessage, ProgramId, SectorId, SectorLogLengthRequest, SectorRequest, SectorResponse,
};
use grid_net::{NetworkConfig, NetworkEvent, NetworkService};

use crate::{addr, connect, loopback, service, spawn_responder, wait_for};

fn log_length_request() -> SectorRequest {
    SectorRequest::LogLength(SectorLogLengthRequest {
        program_id: ProgramId::from([0u8; 32]),
        sector_id: SectorId::from_bytes(vec![0xAA; 32]),
    })
}

#[tokio::test]
async fn two_zodes_connect_over_loopback() {
    let mut a = service(1).await;
    let mut b = service(2).await;
    connect(&mut a, &mut b).await;
    assert_eq!(a.connected_peers(), vec![*b.local_zode_id()]);
    assert_eq!(b.connected_peers(), vec![*a.local_zode_id()]);
    assert!(a
        .peer_last_activity_millis()
        .contains_key(b.local_zode_id()));
    let with_addrs = a.connected_peers_with_addrs();
    assert_eq!(with_addrs.len(), 1);
    assert!(with_addrs[0].1.contains(&addr(&b)));
    assert!(a
        .all_known_peer_addrs()
        .iter()
        .any(|(p, addrs)| p == b.local_zode_id() && addrs.contains(&addr(&b))));
}

#[tokio::test]
async fn startup_reports_listen_address() {
    let mut svc = NetworkService::new(NetworkConfig::new(loopback()))
        .await
        .unwrap();
    let listen = wait_for(&mut svc, |e| match e {
        NetworkEvent::ListenAddress(a) => Some(a),
        _ => None,
    })
    .await;
    assert_eq!(listen.node(), *svc.local_zode_id());
    assert_eq!(svc.listen_addresses(), vec![listen]);
}

#[tokio::test]
async fn close_releases_the_port() {
    let mut svc = service(3).await;
    let port = match addr(&svc) {
        grid_net::Addr::Direct { port, .. } => port,
        other => panic!("unexpected {other}"),
    };
    svc.close().await;
    assert!(svc.next_event().await.is_none());
    assert!(svc.subscribe("t").is_err());
    let again = NetworkConfig::new(vec![format!("127.0.0.1:{port}").parse().unwrap()]);
    NetworkService::new(again).await.unwrap();
}

#[tokio::test]
async fn sector_request_response_round_trip() {
    let mut a = service(4).await;
    let mut b = service(5).await;
    connect(&mut a, &mut b).await;
    let b_id = *b.local_zode_id();
    let _responder = spawn_responder(b);

    let id = a.send_sector_request(&b_id, log_length_request());
    let (peer, got, response) = wait_for(&mut a, |e| match e {
        NetworkEvent::SectorRequestResult {
            peer,
            request_id,
            response,
        } => Some((peer, request_id, response)),
        _ => None,
    })
    .await;
    assert_eq!((peer, got), (b_id, id));
    match *response {
        SectorResponse::LogLength(r) => assert_eq!(r.length, 42),
        other => panic!("expected LogLength, got {other:?}"),
    }
}

#[tokio::test]
async fn request_to_unconnected_peer_fails() {
    let mut a = service(6).await;
    let stranger = grid_net::NodeKey::from_seed(&[7; 32]).node_id();
    let id = a.send_sector_request(&stranger, log_length_request());
    let (peer, got) = wait_for(&mut a, |e| match e {
        NetworkEvent::SectorOutboundFailure {
            peer, request_id, ..
        } => Some((peer, request_id)),
        _ => None,
    })
    .await;
    assert_eq!((peer, got), (stranger, id));
}

#[tokio::test]
async fn direct_message_is_acknowledged() {
    let mut a = service(8).await;
    let mut b = service(9).await;
    connect(&mut a, &mut b).await;
    let (a_id, b_id) = (*a.local_zode_id(), *b.local_zode_id());

    let msg = DirectMessage {
        topic: "chat".into(),
        payload: b"hello".to_vec(),
    };
    let id = a.send_direct(&b_id, msg.clone());
    let (peer, message, channel) = wait_for(&mut b, |e| match e {
        NetworkEvent::IncomingDirectMessage {
            peer,
            message,
            channel,
        } => Some((peer, message, channel)),
        _ => None,
    })
    .await;
    assert_eq!((peer, &message), (a_id, &msg));
    assert_eq!(channel.peer(), a_id);
    b.send_direct_ack(channel, grid_core::DirectMessageAck { ok: true })
        .unwrap();
    let _driver = spawn_responder(b);

    let (got, ack) = wait_for(&mut a, |e| match e {
        NetworkEvent::DirectMessageResult {
            request_id,
            response,
            ..
        } => Some((request_id, response)),
        _ => None,
    })
    .await;
    assert_eq!(got, id);
    assert!(ack.ok);
}

#[tokio::test]
async fn dropped_channel_sends_an_error_response() {
    let mut a = service(10).await;
    let mut b = service(11).await;
    connect(&mut a, &mut b).await;
    let b_id = *b.local_zode_id();
    let id = a.send_sector_request(&b_id, log_length_request());
    wait_for(&mut b, |e| {
        matches!(e, NetworkEvent::IncomingSectorRequest { .. }).then_some(())
    })
    .await;
    let got = wait_for(&mut a, |e| match e {
        NetworkEvent::SectorOutboundFailure { request_id, .. } => Some(request_id),
        _ => None,
    })
    .await;
    assert_eq!(got, id);
}

#[tokio::test]
async fn dial_failure_is_reported() {
    let mut a = service(12).await;
    let b = service(13).await;
    let b_addr = addr(&b);
    drop(b);
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    a.dial(b_addr.clone()).unwrap();
    let (peer, failed) = wait_for(&mut a, |e| match e {
        NetworkEvent::ConnectionFailed { peer, addr, .. } => Some((peer, addr)),
        _ => None,
    })
    .await;
    assert_eq!((peer, failed), (b_addr.node(), b_addr));
    assert!(a.dial(addr(&a)).is_err());
}
