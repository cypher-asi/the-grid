//! Flood test (p6-gates): two honest zodes keep working while a third peer
//! floods them.
//!
//! Topology: honest zodes A and B, connected to each other, and flooder F
//! connected to both. F is a raw z2z node rather than a zode: it can send
//! anything a malicious zode could (a zode is a z2z node plus a sector
//! handler), but without a zode's outbound queues slowing it down.
//!
//! Phase 1, "valid" flood: concurrent sector requests to A, as fast as F
//! can send them, each carrying ~330 KiB of STARK proof (a real proof for
//! the wrong sector, so A's verifier does the full work, or a garbage proof
//! of the same size), and validly signed gossip appends on a program topic
//! to A and B at 40 per second, the most z2z's per-sender budget (50/s)
//! allows (faster is a budget violation, i.e. invalid traffic). F must stay
//! connected through phase 1. Meanwhile:
//! - B's sector appends to A (retried on `Busy`) and gossip appends both ways
//!   arrive within [`HONEST_BOUND`];
//! - A's event loop stays responsive: a LogLength request from B to A is
//!   answered (a `Busy` answer counts as an answer) within [`RESPONSIVE`],
//!   sampled every 100 ms, both through B's zode and from a plain peer
//!   straight to A, and `status()` returns within the same bound.
//!
//! The test is a timing gate and runs only in optimized builds (see the
//! test's attribute): `cargo test --release -p zode --test it flood`.
//!
//! Phase 2, invalid flood: F publishes forged gossip appends (valid channel
//! signature, invalid writer signature). A and B drop them, strike F, and
//! disconnect and ban it; F cannot reconnect, and A and B stay connected and
//! keep syncing.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use grid_core::{
    ChannelMode, CiphertextHash, ErrorCode, ProofSystem, SchemaHash, SectorAppendRequest, SectorId,
    SectorLogLengthRequest, SectorRequest, SectorResponse, ShapeProof,
};
use grid_crypto::SectorKey;
use grid_net::{Addr, ZodeId, PROTOCOL_SECTOR};
use grid_programs_interlink::interlink::sector_id_for_message;
use grid_programs_interlink::{ChannelId, ZMessage};
use z2z::{Channel, LocalSigner, Node, NodeConfig, PeersConfig};

use crate::{batch_pid, eventually, interlink_pid, writer_key, Append, TestZode};

/// Every honest append must arrive within this bound during the flood.
const HONEST_BOUND: Duration = Duration::from_secs(15);
/// A LogLength request and `status()` must be answered within this bound.
const RESPONSIVE: Duration = Duration::from_secs(1);
/// How long phase 1 runs at least.
const PHASE1: Duration = Duration::from_secs(6);
/// Concurrent request loops of the flooder.
const REQUEST_LOOPS: usize = 6;
/// Phase 1 gossip pace: 40 per second, just under z2z's default per-sender
/// budget of 50 per second.
const GOSSIP_INTERVAL: Duration = Duration::from_millis(25);

/// The flooder: a plain z2z node connected to `addrs`, events drained.
async fn flooder(seed: u8, addrs: &[Addr]) -> Arc<Node> {
    let config = NodeConfig {
        peers: PeersConfig {
            target_peers: 0,
            allow_private_addrs: true,
            ..PeersConfig::default()
        },
        ..NodeConfig::default()
    };
    let node = Arc::new(
        Node::start(config, Arc::new(LocalSigner::from_seed(&[seed; 32])))
            .await
            .unwrap(),
    );
    for addr in addrs {
        node.dial(addr).await.unwrap();
    }
    let events = Arc::clone(&node);
    tokio::spawn(async move {
        loop {
            let _ = events.next_event().await;
        }
    });
    node
}

/// A sector append to A carrying a real STARK proof for another sector
/// (fails only in the verifier), and one carrying a garbage proof of the
/// same size.
fn proof_requests() -> [Vec<u8>; 2] {
    let key = writer_key(8);
    let channel = ChannelId::from_str_id("p6-flood");
    let msg = ZMessage {
        sender_did: key.did(),
        channel_id: channel.clone(),
        content: "flood".into(),
        timestamp_ms: 1,
    };
    let proved_for = sector_id_for_message(&channel, ChannelMode::Encrypted, 1, &key.did());
    let target = sector_id_for_message(&channel, ChannelMode::Encrypted, 2, &key.did());
    let (blob, proof) = grid_sdk::sector::interlink_seal_and_prove(
        &msg,
        &SectorKey::from_bytes([1; 32]),
        &interlink_pid(),
        &proved_for,
    )
    .expect("proves");
    let blob = blob.into_bytes();
    let request = |proof: ShapeProof| {
        let writer = grid_crypto::sign_append(
            &key,
            &interlink_pid(),
            &target,
            ChannelMode::Encrypted,
            &blob,
        )
        .unwrap();
        grid_core::encode_canonical(&SectorRequest::Append(SectorAppendRequest {
            program_id: interlink_pid(),
            sector_id: target.clone(),
            entry: blob.clone(),
            shape_proof: Some(proof),
            mode: ChannelMode::Encrypted,
            writer: Some(writer),
        }))
        .unwrap()
    };
    let garbage = ShapeProof {
        proof_system: ProofSystem::Stark,
        ciphertext_hash: CiphertextHash(proof.ciphertext_hash.0.clone()),
        proof_bytes: vec![0xa5; proof.proof_bytes.len()],
        schema_hash: SchemaHash(proof.schema_hash.0.clone()),
        size_bucket: proof.size_bucket,
    };
    [request(proof), request(garbage)]
}

/// A 32-byte sector id (what storage accepts) starting with `tag`.
fn sector(tag: &[u8]) -> SectorId {
    let mut id = tag.to_vec();
    id.resize(32, 0x5f);
    SectorId::from_bytes(id)
}

/// Validly signed gossip appends to the [`batch_pid`] test program.
fn valid_gossip(n: usize) -> Vec<Vec<u8>> {
    let key = writer_key(9);
    (0..n)
        .map(|i| {
            Append::signed(
                &key,
                batch_pid(),
                sector(&[0xf1, i as u8]),
                ChannelMode::Public,
                format!("flood {i}").into_bytes(),
            )
            .gossip_bytes()
        })
        .collect()
}

/// A gossip append whose writer signature does not verify.
fn forged_gossip(i: u32) -> Vec<u8> {
    let key = writer_key(10);
    let mut a = Append::signed(
        &key,
        batch_pid(),
        sector(&i.to_be_bytes()),
        ChannelMode::Public,
        b"signed".to_vec(),
    );
    a.entry = b"forged".to_vec();
    a.gossip_bytes()
}

#[derive(Default)]
struct FloodStats {
    requests_sent: AtomicU64,
    requests_refused: AtomicU64,
    gossip_published: AtomicU64,
}

/// Start phase 1 on F; it runs until `stop`.
fn start_valid_flood(f: &Arc<Node>, a: ZodeId, stop: &Arc<AtomicBool>, stats: &Arc<FloodStats>) {
    let bodies = Arc::new(proof_requests());
    for i in 0..REQUEST_LOOPS {
        let (f, stop, stats, bodies) = (
            Arc::clone(f),
            Arc::clone(stop),
            Arc::clone(stats),
            Arc::clone(&bodies),
        );
        tokio::spawn(async move {
            let mut n = i;
            while !stop.load(Ordering::Relaxed) {
                let body = bodies[n % 2].clone();
                n += 1;
                stats.requests_sent.fetch_add(1, Ordering::Relaxed);
                match f.request(a, PROTOCOL_SECTOR, body).await {
                    Ok(_) => {}
                    Err(z2z::Error::NotConnected(_)) => break,
                    Err(_) => {
                        stats.requests_refused.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        });
    }
    let topic = Channel::public(&grid_core::program_topic(&batch_pid()));
    let gossip = valid_gossip(32);
    let (f, stop, stats) = (Arc::clone(f), Arc::clone(stop), Arc::clone(stats));
    tokio::task::spawn_blocking(move || {
        let mut i = 0;
        let start = Instant::now();
        while !stop.load(Ordering::Relaxed) {
            // As fast as the per-sender budget allows (faster is invalid
            // traffic, which phase 2 covers).
            let due = start + GOSSIP_INTERVAL * i as u32;
            if let Some(wait) = due.checked_duration_since(Instant::now()) {
                std::thread::sleep(wait);
            }
            if f.publish(&topic, &gossip[i % gossip.len()]).is_ok() {
                stats.gossip_published.fetch_add(1, Ordering::Relaxed);
            }
            i += 1;
            if f.peers().is_empty() {
                break;
            }
        }
    });
}

/// Sample B -> A LogLength latency and A's `status()` time every 100 ms
/// until `stop`; returns the worst of each.
fn start_monitor(
    a: Arc<TestZode>,
    b: Arc<TestZode>,
    stop: Arc<AtomicBool>,
) -> tokio::task::JoinHandle<(Duration, Duration, u32)> {
    tokio::spawn(async move {
        let (mut worst_request, mut worst_status, mut samples) =
            (Duration::ZERO, Duration::ZERO, 0);
        let request = SectorRequest::LogLength(SectorLogLengthRequest {
            program_id: batch_pid(),
            sector_id: sector(&[0xee]),
        });
        while !stop.load(Ordering::Relaxed) {
            let t = Instant::now();
            let answered = tokio::time::timeout(
                RESPONSIVE * 5,
                b.zode
                    .sector_request(&grid_net::format_zode_id(&a.id()), request.clone()),
            )
            .await;
            let took = t.elapsed();
            match answered {
                Ok(Ok(SectorResponse::LogLength(r))) => {
                    assert!(
                        r.error_code.is_none() || r.error_code == Some(ErrorCode::Busy),
                        "{r:?}"
                    );
                }
                other => panic!("LogLength during the flood: {other:?} after {took:?}"),
            }
            worst_request = worst_request.max(took);
            let t = Instant::now();
            let status = a.zode.status();
            worst_status = worst_status.max(t.elapsed());
            assert!(status.peer_count >= 1);
            samples += 1;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        (worst_request, worst_status, samples)
    })
}

/// A plain peer P sends LogLength requests straight to A every 100 ms
/// until `stop` (A's event loop only, no second zode's loop in the path);
/// returns the worst latency and the sample count.
fn start_probe(
    p: Arc<Node>,
    a: ZodeId,
    stop: Arc<AtomicBool>,
) -> tokio::task::JoinHandle<(Duration, u32)> {
    tokio::spawn(async move {
        let body = grid_core::encode_canonical(&SectorRequest::LogLength(SectorLogLengthRequest {
            program_id: batch_pid(),
            sector_id: sector(&[0xed]),
        }))
        .unwrap();
        let (mut worst, mut n) = (Duration::ZERO, 0);
        while !stop.load(Ordering::Relaxed) {
            let t = Instant::now();
            let answer = p
                .request_with_timeout(a, PROTOCOL_SECTOR, body.clone(), RESPONSIVE * 5)
                .await;
            let took = t.elapsed();
            let response: SectorResponse = grid_core::decode_canonical(
                &answer.unwrap_or_else(|e| panic!("probe: {e} after {took:?}")),
            )
            .unwrap();
            assert!(
                matches!(response, SectorResponse::LogLength(_)),
                "{response:?}"
            );
            worst = worst.max(took);
            n += 1;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        (worst, n)
    })
}

/// `from` appends `append` to `to` over the network, retrying while `to`
/// is busy; returns how long it took.
async fn honest_append(from: &TestZode, to: &TestZode, append: &Append) -> Duration {
    let start = Instant::now();
    loop {
        assert!(
            start.elapsed() < HONEST_BOUND,
            "honest append not through after {HONEST_BOUND:?}"
        );
        let response = from
            .zode
            .sector_request(&grid_net::format_zode_id(&to.id()), append.request())
            .await;
        match response {
            Ok(SectorResponse::Append(r)) if r.ok => return start.elapsed(),
            Ok(SectorResponse::Append(r)) if r.error_code == Some(ErrorCode::Busy) => {}
            Err(_) => {} // a z2z-level refusal (busy, rate limit) or timeout
            other => panic!("honest append refused: {other:?}"),
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// `from` publishes `append` (republishing, bounded) until `to` stores it;
/// returns how long it took.
async fn honest_gossip(from: &TestZode, to: &TestZode, append: &Append) -> Duration {
    let start = Instant::now();
    let mut tick = 0u32;
    while to.stored(append).is_none() {
        assert!(
            start.elapsed() < HONEST_BOUND,
            "honest gossip not through after {HONEST_BOUND:?}"
        );
        if tick.is_multiple_of(10) {
            from.zode.publish(append.topic(), append.gossip_bytes());
        }
        tick += 1;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    start.elapsed()
}

/// A timing gate, meaningful only in an optimized build: unoptimized
/// ML-DSA-87 and ChaCha20-Poly1305 are tens of times slower, and three nodes
/// doing flood-rate crypto in one test process starve its runtime (requests
/// then take seconds on every path, flooded or not). Run it with
/// `cargo test --release -p zode --test it flood`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg_attr(
    debug_assertions,
    ignore = "timing gate: run with --release (cargo test --release -p zode --test it flood)"
)]
async fn honest_traffic_survives_a_flooding_peer() {
    let a = Arc::new(TestZode::listening(121).await);
    let b = Arc::new(TestZode::listening(122).await);
    b.connect(&a, a.direct_addr().await).await;
    let f = flooder(123, &[a.direct_addr().await, b.direct_addr().await]).await;
    let f_id = f.node_id();
    a.wait_connected(&f_id).await;
    b.wait_connected(&f_id).await;
    // The plain peer that probes A's responsiveness directly.
    let p = flooder(124, &[a.direct_addr().await]).await;
    a.wait_connected(&p.node_id()).await;

    // Warm-up: F's publishes reach A once F has seen A's subscription.
    let topic = Channel::public(&grid_core::program_topic(&batch_pid()));
    let warmup = Append::signed(
        &writer_key(9),
        batch_pid(),
        sector(&[0xf0]),
        ChannelMode::Public,
        b"warm-up".to_vec(),
    );
    let mut tick = 0u32;
    eventually("F's warm-up gossip on A and B", || {
        tick += 1;
        if tick % 10 == 1 {
            let _ = f.publish(&topic, &warmup.gossip_bytes());
        }
        let done = a.stored(&warmup).is_some() && b.stored(&warmup).is_some();
        async move { done.then_some(()) }
    })
    .await;

    // Phase 1: the valid flood, with honest traffic and the monitor.
    let stop = Arc::new(AtomicBool::new(false));
    let stats = Arc::new(FloodStats::default());
    let phase1 = Instant::now();
    start_valid_flood(&f, a.id(), &stop, &stats);
    let monitor = start_monitor(Arc::clone(&a), Arc::clone(&b), Arc::clone(&stop));
    let probe = start_probe(p, a.id(), Arc::clone(&stop));
    let mut worst_honest = Duration::ZERO;
    let mut round = 0u64;
    while round < 3 || phase1.elapsed() < PHASE1 {
        let key = writer_key(1);
        let direct = Append::interlink_public(&key, &format!("direct {round}"), 80_000 + round);
        let to_b = Append::interlink_public(&key, &format!("A to B {round}"), 81_000 + round);
        let to_a = Append::interlink_public(&key, &format!("B to A {round}"), 82_000 + round);
        worst_honest = worst_honest.max(honest_append(&b, &a, &direct).await);
        worst_honest = worst_honest.max(honest_gossip(&a, &b, &to_b).await);
        worst_honest = worst_honest.max(honest_gossip(&b, &a, &to_a).await);
        round += 1;
    }
    let f_survived_phase1 = a.is_connected(&f_id);
    stop.store(true, Ordering::Relaxed);
    let (worst_request, worst_status, samples) = monitor.await.unwrap();
    let (worst_probe, probes) = probe.await.unwrap();
    let metrics = a.zode.status().metrics;
    eprintln!(
        "flood phase 1: {:?}, {} honest rounds (worst {worst_honest:?}); F sent {} proof \
         requests ({} refused) and {} gossip appends, F still connected: {f_survived_phase1}; \
         A: {} requests busy, {} gossip dropped busy, {} policy rejections; LogLength \
         worst {worst_request:?} over {samples} samples (direct probe worst {worst_probe:?} \
         over {probes}), status() worst {worst_status:?}",
        phase1.elapsed(),
        round,
        stats.requests_sent.load(Ordering::Relaxed),
        stats.requests_refused.load(Ordering::Relaxed),
        stats.gossip_published.load(Ordering::Relaxed),
        metrics.requests_busy,
        metrics.gossip_dropped_busy,
        metrics.policy_rejections,
    );
    assert!(samples >= 5, "too few responsiveness samples: {samples}");
    assert!(
        worst_request < RESPONSIVE,
        "LogLength took {worst_request:?} during the flood"
    );
    assert!(
        probes >= 5 && worst_probe < RESPONSIVE,
        "direct LogLength took {worst_probe:?}"
    );
    assert!(f_survived_phase1, "F was cut off for paced valid traffic");
    assert!(
        worst_status < RESPONSIVE,
        "status() took {worst_status:?} during the flood"
    );
    assert!(stats.requests_sent.load(Ordering::Relaxed) > 0);

    // Phase 2: invalid gossip until both honest zodes have cut F off.
    let mut i = 0u32;
    eventually("A and B disconnecting the flooder", || {
        for _ in 0..8 {
            let _ = f.publish(&topic, &forged_gossip(i));
            i += 1;
        }
        let gone = !a.is_connected(&f_id) && !b.is_connected(&f_id) && f.peers().is_empty();
        async move { gone.then_some(()) }
    })
    .await;
    assert!(i > 0);

    // F is banned: a new connection from it does not stay up.
    let redial = f.dial(&a.direct_addr().await).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        !a.is_connected(&f_id),
        "the banned flooder reconnected to A (dial: {redial:?})"
    );
    // No forged append was stored.
    let storage = a.zode.storage();
    for j in 0..i {
        let sector = sector(&j.to_be_bytes());
        assert_eq!(
            grid_storage::SectorStore::log_length(&**storage, &batch_pid(), &sector).unwrap(),
            0
        );
    }

    // A and B are still connected and still sync.
    assert!(a.is_connected(&b.id()) && b.is_connected(&a.id()));
    let after = Append::interlink_public(&writer_key(1), "after the flood", 83_000);
    honest_gossip(&a, &b, &after).await;
    honest_append(
        &a,
        &b,
        &Append::interlink_public(&writer_key(1), "after, direct", 83_001),
    )
    .await;

    drop(f);
    let (a, b) = (Arc::into_inner(a).unwrap(), Arc::into_inner(b).unwrap());
    a.shutdown().await;
    b.shutdown().await;
}
