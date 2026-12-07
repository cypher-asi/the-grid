//! Zode integration tests: the Phase 4 done checks of
//! `docs/security/pq-hardening-plan.md` at the zode level. Real
//! [`zode::Zode`]s with temporary storage talk over loopback z2z, directly
//! and through a z2z relay started inside the test.
//!
//! Phase 6 (p6-gates) adds `authz` (every sector request type from a remote
//! peer: writers, KV, unserved programs, sector filter), `proofs` (Interlink
//! v2 encrypted appends with wrong proofs) and `flood` (a flooding peer
//! next to honest traffic).

mod authz;
mod batch;
mod direct;
mod flood;
mod forged;
mod proofs;
mod relay;

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use grid_core::{
    ChannelMode, GossipSectorAppend, ProgramId, SectorAppendRequest, SectorAppendResponse,
    SectorId, SectorReadLogRequest, SectorReadLogResponse, SectorRequest, SectorResponse,
    WriterSignature,
};
use grid_net::{format_zode_id, Addr, NetworkConfig, NodeKey, ZodeId};
use grid_programs_interlink::interlink::sector_id_for_message;
use grid_programs_interlink::{ChannelId, InterlinkDescriptor, ZMessage};
use grid_storage::SectorStore;
use tempfile::TempDir;
use z2z::{LocalSigner, Node, NodeConfig, PeersConfig, RelayConfig, RelayServerConfig};
use zid::{IdentityId, IdentitySigningKey};
use zode::{SectorLimitsConfig, Zode, ZodeConfig};

/// Upper bound of every wait.
pub const WAIT: Duration = Duration::from_secs(20);
/// Polling interval of every wait.
pub const POLL: Duration = Duration::from_millis(50);

/// Poll `check` every [`POLL`] until it returns `Some`, for at most
/// [`WAIT`].
pub async fn eventually<T, F, Fut>(what: &str, mut check: F) -> T
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Option<T>>,
{
    let poll = async {
        loop {
            if let Some(t) = check().await {
                return t;
            }
            tokio::time::sleep(POLL).await;
        }
    };
    tokio::time::timeout(WAIT, poll)
        .await
        .unwrap_or_else(|_| panic!("timed out after {WAIT:?} waiting for {what}"))
}

pub fn loopback() -> Vec<SocketAddr> {
    vec!["127.0.0.1:0".parse().unwrap()]
}

/// Network config of a test zode: fixed key, private addresses allowed, no
/// automatic dialing.
pub fn net(seed: u8, listen: Vec<SocketAddr>) -> NetworkConfig {
    NetworkConfig::new(listen)
        .with_key(NodeKey::from_seed(&[seed; 32]))
        .with_allow_private_addrs(true)
        .with_target_peers(0)
}

/// A test program with the default rules (any authenticated writer, both
/// modes, no schema, no proof), subscribed through `ZodeConfig.topics`.
pub fn batch_pid() -> ProgramId {
    ProgramId::from([0x42; 32])
}

/// The Interlink v2 program (a default program).
pub fn interlink_pid() -> ProgramId {
    InterlinkDescriptor::v2().program_id().unwrap()
}

/// A running zode and its storage directory.
pub struct TestZode {
    pub zode: Zode,
    _dir: TempDir,
}

impl TestZode {
    /// Start a zode on `network` with default programs on, RPC off, the
    /// [`batch_pid`] test program subscribed and an entry limit large
    /// enough for 330 KiB entries.
    pub async fn start(network: NetworkConfig) -> Self {
        Self::start_with(network, |_| {}).await
    }

    /// Like [`TestZode::start`], with `adjust` applied to the config last.
    pub async fn start_with(network: NetworkConfig, adjust: impl FnOnce(&mut ZodeConfig)) -> Self {
        let dir = TempDir::new().unwrap();
        let mut config = ZodeConfig {
            network,
            sector_limits: SectorLimitsConfig {
                max_slot_size_bytes: 400 * 1024,
                ..SectorLimitsConfig::default()
            },
            ..ZodeConfig::default()
        };
        config.storage.path = dir.path().join("data");
        config.rpc.enabled = false;
        config.topics.insert(batch_pid());
        adjust(&mut config);
        let zode = Zode::start(config).await.unwrap();
        Self { zode, _dir: dir }
    }

    /// A zode listening on loopback.
    pub async fn listening(seed: u8) -> Self {
        Self::start(net(seed, loopback())).await
    }

    pub fn id(&self) -> ZodeId {
        self.zode.node_key().node_id()
    }

    pub async fn addrs(&self) -> Vec<Addr> {
        self.zode.network().lock().await.listen_addresses()
    }

    pub async fn direct_addr(&self) -> Addr {
        self.addrs()
            .await
            .into_iter()
            .find(|a| matches!(a, Addr::Direct { .. }))
            .expect("direct listen address")
    }

    /// The relayed address, once the relay reservation is in place.
    pub async fn relayed_addr(&self) -> Addr {
        eventually("a relay reservation", || async {
            self.addrs()
                .await
                .into_iter()
                .find(|a| matches!(a, Addr::Relayed { .. }))
        })
        .await
    }

    pub fn is_connected(&self, peer: &ZodeId) -> bool {
        self.zode
            .status()
            .connected_peers
            .contains(&format_zode_id(peer))
    }

    pub async fn wait_connected(&self, peer: &ZodeId) {
        eventually("a connection", || async {
            self.is_connected(peer).then_some(())
        })
        .await;
    }

    /// Dial `addr` and wait until both sides see the connection.
    pub async fn connect(&self, other: &TestZode, addr: Addr) {
        self.zode.network().lock().await.dial(addr).unwrap();
        self.wait_connected(&other.id()).await;
        other.wait_connected(&self.id()).await;
    }

    /// Send `request` to `peer` over the network and wait for the answer.
    pub async fn request(&self, peer: &ZodeId, request: SectorRequest) -> SectorResponse {
        self.zode
            .sector_request(&format_zode_id(peer), request)
            .await
            .unwrap_or_else(|e| panic!("sector request failed: {e}"))
    }

    pub async fn append(&self, peer: &ZodeId, append: &Append) -> SectorAppendResponse {
        match self.request(peer, append.request()).await {
            SectorResponse::Append(r) => r,
            other => panic!("unexpected response {other:?}"),
        }
    }

    pub async fn read_log(
        &self,
        peer: &ZodeId,
        program_id: ProgramId,
        sector_id: &SectorId,
    ) -> SectorReadLogResponse {
        let request = SectorRequest::ReadLog(SectorReadLogRequest {
            program_id,
            sector_id: sector_id.clone(),
            from_index: 0,
            max_entries: 16,
        });
        match self.request(peer, request).await {
            SectorResponse::ReadLog(r) => r,
            other => panic!("unexpected response {other:?}"),
        }
    }

    /// The entry and writer stored locally at index 0 of the sector.
    pub fn stored(&self, append: &Append) -> Option<(Vec<u8>, Option<WriterSignature>)> {
        let storage = self.zode.storage();
        let entry = storage
            .get_entry(&append.program_id, &append.sector_id, 0)
            .unwrap()?;
        let writer = storage
            .get_writer(&append.program_id, &append.sector_id, 0)
            .unwrap()
            .map(|bytes| grid_core::decode_canonical(&bytes).unwrap());
        Some((entry, writer))
    }

    pub async fn shutdown(self) {
        self.zode.shutdown().await;
    }
}

/// Deterministic ML-DSA-87 identity (writer) key number `seed`.
pub fn writer_key(seed: u8) -> IdentitySigningKey {
    zid::testkit::derive_identity_signing_key_from_seed(&[seed; 32], IdentityId::new([seed; 16]))
        .unwrap()
}

/// One writer-signed append.
#[derive(Clone, Debug)]
pub struct Append {
    pub program_id: ProgramId,
    pub sector_id: SectorId,
    pub entry: Vec<u8>,
    pub mode: ChannelMode,
    pub writer: WriterSignature,
}

impl Append {
    pub fn signed(
        key: &IdentitySigningKey,
        program_id: ProgramId,
        sector_id: SectorId,
        mode: ChannelMode,
        entry: Vec<u8>,
    ) -> Self {
        let writer = grid_crypto::sign_append(key, &program_id, &sector_id, mode, &entry).unwrap();
        Self {
            program_id,
            sector_id,
            entry,
            mode,
            writer,
        }
    }

    /// A public Interlink message from `key` in its own sector.
    pub fn interlink_public(key: &IdentitySigningKey, content: &str, timestamp_ms: u64) -> Self {
        let channel_id = ChannelId::from_str_id("phase4-done-checks");
        let msg = ZMessage {
            sender_did: key.did(),
            channel_id: channel_id.clone(),
            content: content.into(),
            timestamp_ms,
        };
        let sector_id =
            sector_id_for_message(&channel_id, ChannelMode::Public, timestamp_ms, &key.did());
        let entry = msg.encode_canonical().unwrap();
        Self::signed(key, interlink_pid(), sector_id, ChannelMode::Public, entry)
    }

    pub fn request(&self) -> SectorRequest {
        SectorRequest::Append(SectorAppendRequest {
            program_id: self.program_id,
            sector_id: self.sector_id.clone(),
            entry: self.entry.clone(),
            shape_proof: None,
            mode: self.mode,
            writer: Some(self.writer.clone()),
        })
    }

    pub fn gossip(&self) -> GossipSectorAppend {
        GossipSectorAppend {
            program_id: self.program_id,
            sector_id: self.sector_id.clone(),
            index: 0,
            payload: self.entry.clone(),
            shape_proof: None,
            mode: self.mode,
            writer: Some(self.writer.clone()),
        }
    }

    pub fn gossip_bytes(&self) -> Vec<u8> {
        grid_core::encode_canonical(&self.gossip()).unwrap()
    }

    pub fn topic(&self) -> String {
        grid_core::program_topic(&self.program_id)
    }

    /// `response` is exactly this append, with its writer.
    pub fn assert_read_back(&self, response: &SectorReadLogResponse) {
        assert_eq!(response.error_code, None, "read log failed");
        assert_eq!(response.entries.len(), 1, "one entry");
        assert_eq!(response.entries[0].as_ref() as &[u8], self.entry.as_slice());
        assert_eq!(response.writers, vec![Some(self.writer.clone())]);
        grid_crypto::verify_append(
            &self.writer,
            &self.program_id,
            &self.sector_id,
            self.mode,
            &response.entries[0],
        )
        .expect("writer verifies over the read entry");
    }
}

/// A plain z2z node with the relay server, on loopback, drained in the
/// background.
pub async fn start_relay(seed: u8) -> Addr {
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
    let signer = Arc::new(LocalSigner::from_seed(&[seed; 32]));
    let node = Arc::new(Node::start(config, signer).await.unwrap());
    let addr = node.local_addrs()[0].clone();
    tokio::spawn(async move {
        loop {
            let _ = node.next_event().await;
        }
    });
    addr
}

/// Two zodes with no listener, reachable only through a fresh relay; the
/// first is connected to the second through it.
pub async fn relayed_pair(relay_seed: u8, seeds: [u8; 2]) -> (TestZode, TestZode) {
    let relay = start_relay(relay_seed).await;
    let hidden = |seed| net(seed, Vec::new()).with_relays(vec![relay.clone()]);
    let c = TestZode::start(hidden(seeds[0])).await;
    let d = TestZode::start(hidden(seeds[1])).await;
    assert!(c
        .addrs()
        .await
        .iter()
        .all(|a| !matches!(a, Addr::Direct { .. })));
    let d_addr = d.relayed_addr().await;
    assert!(matches!(&d_addr, Addr::Relayed { target, relay: r, .. }
        if *target == d.id() && *r == relay.node()));
    c.relayed_addr().await;
    c.connect(&d, d_addr).await;
    (c, d)
}

/// Two loopback zodes, the first connected to the second directly.
pub async fn direct_pair(seeds: [u8; 2]) -> (TestZode, TestZode) {
    let a = TestZode::listening(seeds[0]).await;
    let b = TestZode::listening(seeds[1]).await;
    b.connect(&a, a.direct_addr().await).await;
    (a, b)
}
