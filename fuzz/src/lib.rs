//! Shared harness code for the p6-gates fuzz targets
//! (`docs/security/pq-hardening-plan.md`, Phase 6).
//!
//! Every target uses public APIs only. Parsers that are private to z2z (the
//! channel envelope, the peer-exchange message, the relay message and the
//! request/response header) are reached through their nearest public entry
//! point: a live [`z2z::Node`] on loopback, fed by a raw authenticated
//! [`z2z::Connection`] that sends the fuzz bytes on the protocol under test
//! ([`NodeTarget`]). A panic in any node task aborts the process (libFuzzer's
//! panic hook), so it is caught even though it happens on another task.

use std::fmt::Debug;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::de::DeserializeOwned;
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::runtime::Runtime;
use z2z::{
    Addr, Channel, ChannelConfig, Connection, Event, LocalSigner, Node, NodeConfig, NodeId,
    PeersConfig, RateLimit, RelayConfig, RelayServerConfig, Session, Signer, TcpConfig,
    PROTO_REQRES,
};

pub use serde;

/// The process-wide runtime (two workers, so node tasks run while a target
/// waits).
pub fn runtime() -> &'static Runtime {
    static RT: OnceLock<Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("tokio runtime")
    })
}

/// Fixed signer number `n` (0..8), built once.
pub fn signer(n: usize) -> Arc<LocalSigner> {
    static SIGNERS: OnceLock<Vec<Arc<LocalSigner>>> = OnceLock::new();
    let all = SIGNERS.get_or_init(|| {
        (0..8u8)
            .map(|i| Arc::new(LocalSigner::from_seed(&[0xA0 + i; 32])))
            .collect()
    });
    Arc::clone(&all[n % all.len()])
}

/// Milliseconds since the Unix epoch.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

// ---------------------------------------------------------------------------
// Byte cursor
// ---------------------------------------------------------------------------

/// Reads fixed-width values from fuzz input; past the end it yields zeros.
pub struct Cursor<'a>(pub &'a [u8]);

impl<'a> Cursor<'a> {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn u8(&mut self) -> u8 {
        match self.0.split_first() {
            Some((&b, rest)) => {
                self.0 = rest;
                b
            }
            None => 0,
        }
    }

    pub fn u16(&mut self) -> u16 {
        u16::from_be_bytes([self.u8(), self.u8()])
    }

    pub fn bytes(&mut self, n: usize) -> &'a [u8] {
        let n = n.min(self.0.len());
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        head
    }

    pub fn rest(&mut self) -> &'a [u8] {
        self.bytes(self.0.len())
    }
}

// ---------------------------------------------------------------------------
// Canonical CBOR
// ---------------------------------------------------------------------------

/// Fuzz `grid_core::decode_canonical::<T>`: it never panics, and anything
/// it accepts re-encodes to exactly the input (one encoding per value).
pub fn canonical_cbor<T>(data: &[u8])
where
    T: Serialize + DeserializeOwned + PartialEq + Debug,
{
    if let Ok(value) = grid_core::decode_canonical::<T>(data) {
        let again = grid_core::encode_canonical(&value).expect("accepted value re-encodes");
        assert_eq!(
            again, data,
            "decode_canonical accepted a non-canonical encoding"
        );
        let twice: T = grid_core::decode_canonical(&again).expect("re-encoding decodes");
        assert_eq!(twice, value, "round trip changed the value");
    }
    // The lenient decoder (Zephyr global gossip) must not panic either.
    let _ = grid_core::decode_cbor_lenient::<T>(data);
}

// ---------------------------------------------------------------------------
// Handshakes over in-memory streams
// ---------------------------------------------------------------------------

/// Room for every handshake message, so no side blocks on a write.
pub const DUPLEX_BUF: usize = 1 << 20;

/// Run an honest handshake between `initiator` and `responder` in memory.
pub async fn handshake(initiator: &LocalSigner, responder: &LocalSigner) -> (Session, Session) {
    let (mut a, mut b) = tokio::io::duplex(DUPLEX_BUF);
    let (i, r) = tokio::join!(
        z2z::initiate(&mut a, initiator, responder.node_id()),
        z2z::respond(&mut b, responder)
    );
    (i.expect("honest initiator"), r.expect("honest responder").0)
}

/// Read one `len (u32 BE) || msg` handshake message.
pub async fn read_frame(s: &mut DuplexStream) -> Option<Vec<u8>> {
    let len = s.read_u32().await.ok()? as usize;
    if len > z2z::MAX_HANDSHAKE_MESSAGE {
        return None;
    }
    let mut buf = vec![0u8; len];
    s.read_exact(&mut buf).await.ok()?;
    Some(buf)
}

/// Write one handshake message with an explicit length prefix.
pub async fn write_frame(s: &mut DuplexStream, declared_len: u32, msg: &[u8]) -> bool {
    let mut out = declared_len.to_be_bytes().to_vec();
    out.extend_from_slice(msg);
    s.write_all(&out).await.is_ok() && s.flush().await.is_ok()
}

// ---------------------------------------------------------------------------
// An in-memory writer whose bytes can be taken and tampered with
// ---------------------------------------------------------------------------

/// `AsyncWrite` into a shared buffer.
#[derive(Clone, Default)]
pub struct SharedBuf(pub Arc<Mutex<Vec<u8>>>);

impl SharedBuf {
    pub fn with<R>(&self, f: impl FnOnce(&mut Vec<u8>) -> R) -> R {
        f(&mut self.0.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

impl AsyncWrite for SharedBuf {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.with(|v| v.extend_from_slice(buf));
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

// ---------------------------------------------------------------------------
// A live node fed by a raw connection
// ---------------------------------------------------------------------------

/// The public channel the target node subscribes to.
pub fn public_channel() -> Channel {
    Channel::public("fuzz/public")
}

/// The encrypted channel the target node subscribes to.
pub fn encrypted_channel() -> Channel {
    Channel::encrypted("fuzz/encrypted")
}

/// Application protocol of the liveness ping.
const PING_PROTOCOL: u16 = 0x7f7f;
/// Signers the client rotates through on reconnects (one connection per
/// peer, and the node may not have noticed the last one closing yet).
const CLIENT_SIGNERS: usize = 6;

/// A node on loopback with a relay server and two subscribed channels, and
/// the raw client connection the fuzz bytes go through.
pub struct NodeTarget {
    pub node: Arc<Node>,
    addr: Addr,
    conn: tokio::sync::Mutex<Option<(Connection, Arc<LocalSigner>)>>,
    next_signer: AtomicUsize,
    next_ping: AtomicU64,
}

/// The process-wide [`NodeTarget`].
pub fn node_target() -> &'static NodeTarget {
    static TARGET: OnceLock<NodeTarget> = OnceLock::new();
    TARGET.get_or_init(|| runtime().block_on(NodeTarget::start()))
}

impl NodeTarget {
    async fn start() -> Self {
        let config = NodeConfig {
            listen: vec!["127.0.0.1:0".parse().expect("socket address")],
            tcp: TcpConfig {
                handshakes_per_ip: u32::MAX,
                ..TcpConfig::default()
            },
            request_rate: RateLimit {
                burst: 1 << 20,
                per_sec: 1 << 20,
            },
            channel: ChannelConfig {
                // Invalid messages are the point: keep the client unbanned
                // (a ban would also cover 127.0.0.1). Not larger: z2z
                // preallocates `strike_threshold` timestamps per connection
                // (`Strikes::new`), so 1 << 30 asks for 16 GiB.
                strike_threshold: 10_000,
                strike_window: Duration::from_secs(1),
                conn_budget: RateLimit {
                    burst: 1 << 20,
                    per_sec: 1 << 20,
                },
                sender_budget: RateLimit {
                    burst: 1 << 20,
                    per_sec: 1 << 20,
                },
                ..ChannelConfig::default()
            },
            peers: PeersConfig {
                target_peers: 0,
                allow_private_addrs: true,
                ..PeersConfig::default()
            },
            relay: RelayConfig {
                server: Some(RelayServerConfig::default()),
                ..RelayConfig::default()
            },
            ban_duration: Duration::from_millis(1),
            ..NodeConfig::default()
        };
        let node = Arc::new(
            Node::start(config, signer(7) as Arc<dyn Signer>)
                .await
                .expect("node starts"),
        );
        node.subscribe(&public_channel()).expect("subscribe");
        node.subscribe(&encrypted_channel()).expect("subscribe");
        let addr = node.local_addrs()[0].clone();
        let events = Arc::clone(&node);
        tokio::spawn(async move {
            loop {
                if let Event::InboundRequest {
                    body, responder, ..
                } = events.next_event().await
                {
                    let _ = responder.respond(body).await;
                }
            }
        });
        Self {
            node,
            addr,
            conn: tokio::sync::Mutex::new(None),
            next_signer: AtomicUsize::new(0),
            next_ping: AtomicU64::new(1 << 40),
        }
    }

    /// The node's id.
    pub fn node_id(&self) -> NodeId {
        self.node.node_id()
    }

    /// Send `body` on `protocol` from the client, then check the
    /// connection with a request/response ping. `build` gets the client's
    /// signer, for targets that sign what they send.
    pub fn send_with(&self, protocol: u16, build: impl FnOnce(&LocalSigner) -> Vec<u8>) {
        runtime().block_on(async {
            let mut guard = self.conn.lock().await;
            if guard.is_none() {
                *guard = self.dial().await;
            }
            let Some((conn, signer)) = guard.as_mut() else {
                return;
            };
            let body = build(signer);
            let alive = conn.send(protocol, &body).await.is_ok() && self.ping(conn).await;
            if !alive {
                *guard = None;
            }
        });
    }

    /// Send raw `body` on `protocol`.
    pub fn send(&self, protocol: u16, body: &[u8]) {
        self.send_with(protocol, |_| body.to_vec());
    }

    async fn dial(&self) -> Option<(Connection, Arc<LocalSigner>)> {
        for _ in 0..CLIENT_SIGNERS {
            let n = self.next_signer.fetch_add(1, Ordering::Relaxed) % CLIENT_SIGNERS;
            let s = signer(n);
            let attempt = tokio::time::timeout(Duration::from_secs(5), z2z::dial(&self.addr, &*s));
            if let Ok(Ok(conn)) = attempt.await {
                return Some((conn, s));
            }
        }
        None
    }

    /// A request/response round trip; `false` when the node closed the
    /// connection.
    async fn ping(&self, conn: &mut Connection) -> bool {
        let id = self.next_ping.fetch_add(1, Ordering::Relaxed);
        let mut req = vec![0u8];
        req.extend_from_slice(&id.to_be_bytes());
        req.extend_from_slice(&PING_PROTOCOL.to_be_bytes());
        req.extend_from_slice(b"ping");
        if conn.send(PROTO_REQRES, &req).await.is_err() {
            return false;
        }
        let wait = async {
            loop {
                match conn.recv().await {
                    Ok((PROTO_REQRES, msg))
                        if msg.len() >= 9
                            && (msg[0] == 1 || msg[0] == 2)
                            && msg[1..9] == id.to_be_bytes() =>
                    {
                        return true
                    }
                    Ok(_) => continue,
                    Err(_) => return false,
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(2), wait)
            .await
            .unwrap_or(false)
    }
}

/// Sign `signed` as a z2z channel envelope
/// (`ML-DSA-87("z2z:v1:channel-msg" || signed)`, spec
/// `docs/spec/v0.3.0/z2z.md`).
pub fn sign_envelope(signer: &LocalSigner, signed: &[u8]) -> Vec<u8> {
    let mut msg = b"z2z:v1:channel-msg".to_vec();
    msg.extend_from_slice(signed);
    signer.sign(&msg).expect("signs")
}
