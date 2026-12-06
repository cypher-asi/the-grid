//! End-to-end tests over loopback TCP.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use z2z::{dial, dial_with, Addr, Error, Host, Listener, LocalSigner, Signer, TcpConfig};

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
/// Guard against hangs only; every test finishes far sooner.
const GUARD: Duration = Duration::from_secs(60);

fn any_port() -> SocketAddr {
    SocketAddr::new(LOOPBACK, 0)
}

fn addr_of(listener: &Listener, signer: &LocalSigner) -> Addr {
    Addr::Direct {
        node: signer.node_id(),
        host: Host::Ip(LOOPBACK),
        port: listener.local_addr().port(),
    }
}

async fn listener(seed: u8, config: TcpConfig) -> (Listener, Arc<LocalSigner>) {
    let signer = Arc::new(LocalSigner::from_seed(&[seed; 32]));
    let l = Listener::bind_with(any_port(), signer.clone(), config)
        .await
        .unwrap();
    (l, signer)
}

#[tokio::test]
async fn two_nodes_exchange_messages() {
    let (mut server, server_signer) = listener(1, TcpConfig::default()).await;
    let client_signer = LocalSigner::from_seed(&[2; 32]);
    let addr = addr_of(&server, &server_signer);
    let big: Vec<u8> = (0..100_000u32).map(|i| i as u8).collect();

    let (dialed, accepted) = tokio::join!(dial(&addr, &client_signer), server.accept());
    let (mut c, mut s) = (dialed.unwrap(), accepted.unwrap());
    assert_eq!(c.peer(), server_signer.node_id());
    assert_eq!(s.peer(), client_signer.node_id());
    assert_eq!(s.peer_key(), client_signer.verifying_key().as_slice());
    assert_eq!(c.peer_key(), server_signer.verifying_key().as_slice());

    let work = async {
        c.send(1, b"hello").await.unwrap();
        assert_eq!(s.recv().await.unwrap(), (1, b"hello".to_vec()));
        let (r1, r2) = tokio::join!(s.send(2, &big), c.recv());
        r1.unwrap();
        assert_eq!(r2.unwrap(), (2, big.clone()));
        c.send(3, b"").await.unwrap();
        assert_eq!(s.recv().await.unwrap(), (3, Vec::new()));
        drop(c);
        assert!(matches!(s.recv().await, Err(Error::Closed)));
    };
    tokio::time::timeout(GUARD, work).await.unwrap();
}

#[tokio::test]
async fn dial_refuses_wrong_node_id() {
    let (server, _) = listener(1, TcpConfig::default()).await;
    let client = LocalSigner::from_seed(&[2; 32]);
    let impostor = LocalSigner::from_seed(&[3; 32]);
    let addr = addr_of(&server, &impostor);
    let res = dial(&addr, &client).await;
    assert!(matches!(res, Err(Error::WrongPeer { .. })), "{res:?}");
}

#[tokio::test]
async fn dial_rejects_relayed_addresses() {
    let s = LocalSigner::from_seed(&[1; 32]);
    let addr = Addr::Relayed {
        target: s.node_id(),
        relay: s.node_id(),
        host: Host::Ip(LOOPBACK),
        port: 1,
    };
    assert!(matches!(dial(&addr, &s).await, Err(Error::Unsupported(_))));
}

/// The server closes a refused socket at once: reading gives EOF or reset.
async fn assert_refused(mut stream: TcpStream) {
    let mut buf = [0u8; 1];
    let read = tokio::time::timeout(GUARD, stream.read(&mut buf)).await;
    assert!(matches!(read, Ok(Ok(0)) | Ok(Err(_))), "{read:?}");
}

#[tokio::test]
async fn pending_handshake_cap_refuses_excess() {
    let config = TcpConfig {
        max_pending_handshakes: 2,
        ..TcpConfig::default()
    };
    let (server, signer) = listener(1, config).await;
    let target = server.local_addr();
    // Two silent sockets occupy both handshake slots.
    let _a = TcpStream::connect(target).await.unwrap();
    let _b = TcpStream::connect(target).await.unwrap();
    assert_refused(TcpStream::connect(target).await.unwrap()).await;

    let client = LocalSigner::from_seed(&[2; 32]);
    let res = dial(&addr_of(&server, &signer), &client).await;
    assert!(matches!(res, Err(Error::Io { .. })), "{res:?}");
}

#[tokio::test]
async fn per_ip_rate_limit_refuses_excess() {
    let config = TcpConfig {
        handshakes_per_ip: 2,
        rate_window: Duration::from_secs(3600),
        ..TcpConfig::default()
    };
    let (mut server, signer) = listener(1, config.clone()).await;
    let addr = addr_of(&server, &signer);
    let client = LocalSigner::from_seed(&[2; 32]);
    let mut keep = Vec::new();
    for _ in 0..2 {
        let (c, s) = tokio::join!(dial_with(&addr, &client, &config), server.accept());
        keep.push((c.unwrap(), s.unwrap()));
    }
    let res = dial_with(&addr, &client, &config).await;
    assert!(matches!(res, Err(Error::Io { .. })), "{res:?}");
    assert_refused(TcpStream::connect(server.local_addr()).await.unwrap()).await;
}

#[tokio::test]
async fn listener_rejects_zero_limits() {
    let signer: Arc<dyn Signer> = Arc::new(LocalSigner::from_seed(&[1; 32]));
    let config = TcpConfig {
        max_pending_handshakes: 0,
        ..TcpConfig::default()
    };
    let res = Listener::bind_with(any_port(), signer, config).await;
    assert!(matches!(res, Err(Error::Config(_))));
}
