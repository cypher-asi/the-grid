//! Negative proof tests at the zode level (p6-gates): encrypted Interlink v2
//! appends carry a STARK shape proof over the program's fixed layout
//! (`InterlinkDescriptor::fixed_layout`). Zode B sends A appends whose proof
//! is for the wrong sector, the wrong program, a blob under another key,
//! malformed padding, the wrong statement (no layout) or no proof at all;
//! A refuses each with `ProofInvalid` on the single, batch and gossip paths
//! and stores nothing. Every append is validly writer-signed, so only the
//! proof is wrong.
//!
//! Proofs come from the SDK's prover (`grid_sdk::sector::interlink_seal_and_prove`);
//! the malformed-padding witness is built with `grid_proof_stark`'s
//! trace builder. The prover and verifier crates are built with
//! `opt-level = 3` even in debug, so these take seconds, not minutes.

use grid_core::{
    ChannelMode, CiphertextHash, ErrorCode, ProgramId, ProofSystem, SchemaHash,
    SectorAppendRequest, SectorBatchAppendEntry, SectorBatchAppendRequest, SectorId, SectorRequest,
    SectorResponse, ShapeProof,
};
use grid_crypto::SectorKey;
use grid_programs_interlink::interlink::sector_id_for_message;
use grid_programs_interlink::{ChannelId, InterlinkDescriptor, ZMessage};
use grid_proof_stark::air::ShapeAir;
use grid_proof_stark::cipher::{elements_to_bytes, encode_plaintext, Nonce};
use grid_proof_stark::config::{encode_proof, log_height, prove_shape, stark_config, FriSettings};
use grid_proof_stark::params::{Bucket, Val, PUB_DIGEST};
use grid_proof_stark::trace::{build_trace_with_claim, PaddingClaim};
use grid_proof_stark::{expand_key, sector_ids};
use grid_storage::SectorStore;
use p3_field::PrimeCharacteristicRing;
use zode::{GossipAppendResult, GossipRejectReason, LogEvent};

use crate::{batch_pid, direct_pair, eventually, interlink_pid, writer_key, Append, TestZode};

fn channel() -> ChannelId {
    ChannelId::from_str_id("p6-negative-proofs")
}

fn sector_key(byte: u8) -> SectorKey {
    SectorKey::from_bytes([byte; 32])
}

/// An encrypted Interlink v2 message from writer 1, and its sector.
fn message(n: u64) -> (ZMessage, SectorId) {
    let key = writer_key(1);
    let timestamp_ms = 70_000 + n;
    let msg = ZMessage {
        sender_did: key.fingerprint_v2().to_did(),
        channel_id: channel(),
        content: format!("negative proof test {n}"),
        timestamp_ms,
    };
    let sector = sector_id_for_message(
        &channel(),
        ChannelMode::Encrypted,
        timestamp_ms,
        &key.fingerprint_v2().to_did(),
    );
    (msg, sector)
}

/// Seal `msg` under `key` for (`program`, `sector`) and prove it.
fn seal(
    msg: &ZMessage,
    key: &SectorKey,
    program: &ProgramId,
    sector: &SectorId,
) -> (Vec<u8>, ShapeProof) {
    let (blob, proof) =
        grid_sdk::sector::interlink_seal_and_prove(msg, key, program, sector).expect("proves");
    (blob.into_bytes(), proof)
}

/// A writer-signed encrypted Interlink append of `blob` to `sector` with
/// `proof`.
struct Proved {
    append: Append,
    proof: Option<ShapeProof>,
}

impl Proved {
    fn new(sector: SectorId, blob: Vec<u8>, proof: Option<ShapeProof>) -> Self {
        let append = Append::signed(
            &writer_key(1),
            interlink_pid(),
            sector,
            ChannelMode::Encrypted,
            blob,
        );
        Self { append, proof }
    }

    fn request(&self) -> SectorRequest {
        SectorRequest::Append(SectorAppendRequest {
            program_id: self.append.program_id,
            sector_id: self.append.sector_id.clone(),
            entry: self.append.entry.clone(),
            shape_proof: self.proof.clone(),
            mode: ChannelMode::Encrypted,
            writer: Some(self.append.writer.clone()),
        })
    }

    fn batch_entry(&self) -> SectorBatchAppendEntry {
        SectorBatchAppendEntry {
            sector_id: self.append.sector_id.clone(),
            entry: self.append.entry.clone(),
            shape_proof: self.proof.clone(),
            mode: ChannelMode::Encrypted,
            writer: Some(self.append.writer.clone()),
        }
    }

    fn gossip_bytes(&self) -> Vec<u8> {
        let mut g = self.append.gossip();
        g.shape_proof = self.proof.clone();
        grid_core::encode_canonical(&g).unwrap()
    }
}

/// A blob whose plaintext breaks the Interlink layout's padding rules
/// (`stray`: a non-zero reserved element; otherwise a wrong length header),
/// with the best proof a cheating writer can attach: the prover's own proof
/// of the malformed witness when it produces one (release builds), else an
/// honest proof of another blob for the same ids. Either way the claimed
/// ciphertext hash is the malformed blob's real hash, so only the STARK can
/// catch it.
fn malformed_padding(sector: &SectorId, stray: bool) -> Proved {
    let (msg, _) = message(90);
    let layout = InterlinkDescriptor::fixed_layout();
    let bucket = Bucket::OneK;
    let content = layout
        .plan(bucket.blocks())
        .and_then(|plan| plan.encode(&msg.to_layout_values()))
        .expect("record fits the 1 KB bucket");
    let mut pt = encode_plaintext(&content, bucket).expect("fits");
    if stray {
        pt[1] = Val::ONE;
    } else {
        pt[0] -= Val::from_u32(3);
    }
    let fri = FriSettings::PRODUCTION;
    let air = ShapeAir::with_layout(bucket, log_height(bucket, &fri), &layout).expect("air");
    let ids = sector_ids(&interlink_pid(), sector);
    let key = expand_key(&sector_key(1)).expect("key");
    let nonce = Nonce(std::array::from_fn(|i| Val::from_u32(1000 + i as u32)));
    let claim = PaddingClaim::honest(bucket.capacity_bytes());
    let instance = build_trace_with_claim(&air, &ids, &key, &nonce, &pt, claim).expect("trace");
    let blob = instance.sealed.to_bytes();
    let digest = elements_to_bytes(&instance.public_values[PUB_DIGEST..]);
    let config = stark_config(&fri, bucket, &layout.hash()).expect("config");
    let proof_bytes = match prove_shape(&config, &air, instance) {
        Ok(proof) => encode_proof(&proof).expect("encodes"),
        Err(_) => {
            seal(&msg, &sector_key(1), &interlink_pid(), sector)
                .1
                .proof_bytes
        }
    };
    let proof = ShapeProof {
        proof_system: ProofSystem::Stark,
        ciphertext_hash: CiphertextHash(digest),
        proof_bytes,
        schema_hash: SchemaHash(layout.hash().to_vec()),
        size_bucket: bucket.nominal(),
    };
    Proved::new(sector.clone(), blob, Some(proof))
}

/// Every wrong-proof case, each in a sector of its own.
fn bad_proofs() -> Vec<(&'static str, Proved)> {
    let mut out = Vec::new();

    // Proved for sector S1, appended (and signed) to sector S2.
    let (m, s1) = message(1);
    let (_, s2) = message(2);
    let (blob, proof) = seal(&m, &sector_key(1), &interlink_pid(), &s1);
    out.push((
        "proof for another sector",
        Proved::new(s2, blob, Some(proof)),
    ));

    // Proved for another program, appended to Interlink v2.
    let (m, s) = message(3);
    let (blob, proof) = seal(&m, &sector_key(1), &batch_pid(), &s);
    out.push((
        "proof for another program",
        Proved::new(s, blob, Some(proof)),
    ));

    // The blob is sealed under key K2, the proof is for the blob under K1.
    let (m, s) = message(4);
    let (_, proof_k1) = seal(&m, &sector_key(1), &interlink_pid(), &s);
    let (blob_k2, _) = seal(&m, &sector_key(2), &interlink_pid(), &s);
    out.push((
        "proof for the blob under another key",
        Proved::new(s, blob_k2, Some(proof_k1)),
    ));

    // Same, with the claimed hash replaced by the sent blob's real hash.
    let (m, s) = message(5);
    let (_, proof_k1) = seal(&m, &sector_key(1), &interlink_pid(), &s);
    let (blob_k2, proof_k2) = seal(&m, &sector_key(2), &interlink_pid(), &s);
    let relabeled = ShapeProof {
        ciphertext_hash: proof_k2.ciphertext_hash,
        ..proof_k1
    };
    out.push((
        "another key's proof, hash relabeled",
        Proved::new(s, blob_k2, Some(relabeled)),
    ));

    let (_, s) = message(6);
    out.push((
        "malformed padding: stray element",
        malformed_padding(&s, true),
    ));
    let (_, s) = message(7);
    out.push((
        "malformed padding: wrong length header",
        malformed_padding(&s, false),
    ));

    // A plain shape proof (no layout) claiming the Interlink layout.
    let (_, s) = message(8);
    let (blob, plain) =
        grid_proof_stark::seal_and_prove(b"not a record", &sector_key(1), &interlink_pid(), &s)
            .expect("proves");
    let claimed = ShapeProof {
        schema_hash: SchemaHash(InterlinkDescriptor::fixed_layout().hash().to_vec()),
        ..plain
    };
    out.push((
        "plain proof claiming the layout",
        Proved::new(s, blob, Some(claimed)),
    ));

    // A valid proof with its bytes tampered.
    let (m, s) = message(9);
    let (blob, mut proof) = seal(&m, &sector_key(1), &interlink_pid(), &s);
    let mid = proof.proof_bytes.len() / 2;
    proof.proof_bytes[mid] ^= 0x01;
    out.push(("tampered proof bytes", Proved::new(s, blob, Some(proof))));

    // No proof at all.
    let (m, s) = message(10);
    let (blob, _) = seal(&m, &sector_key(1), &interlink_pid(), &s);
    out.push(("no proof", Proved::new(s, blob, None)));
    out
}

fn assert_proof_refused(ok: bool, code: Option<ErrorCode>, label: &str) {
    assert!(!ok, "{label}: accepted");
    assert_eq!(code, Some(ErrorCode::ProofInvalid), "{label}");
}

fn assert_nothing_stored(zode: &TestZode, sector: &SectorId, label: &str) {
    let len = zode
        .zode
        .storage()
        .log_length(&interlink_pid(), sector)
        .unwrap();
    assert_eq!(len, 0, "{label}: stored");
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_proofs_are_refused_on_single_and_batch_appends() {
    let (a, b) = direct_pair([111, 112]).await;
    let cases = bad_proofs();

    for (label, case) in &cases {
        match b.request(&a.id(), case.request()).await {
            SectorResponse::Append(r) => assert_proof_refused(r.ok, r.error_code, label),
            other => panic!("unexpected response {other:?}"),
        }
        assert_nothing_stored(&a, &case.append.sector_id, label);
    }

    // The same cases in one batch, between two valid entries.
    let (m1, s1) = message(11);
    let (b1, p1) = seal(&m1, &sector_key(1), &interlink_pid(), &s1);
    let good1 = Proved::new(s1, b1, Some(p1));
    let (m2, s2) = message(12);
    let (b2, p2) = seal(&m2, &sector_key(3), &interlink_pid(), &s2);
    let good2 = Proved::new(s2, b2, Some(p2));
    let mut entries = vec![good1.batch_entry()];
    entries.extend(cases.iter().map(|(_, c)| c.batch_entry()));
    entries.push(good2.batch_entry());
    // A batch holds about ten proved entries; split it to stay under the cap.
    let mut results = Vec::new();
    for chunk in entries.chunks(6) {
        let request = SectorRequest::BatchAppend(SectorBatchAppendRequest {
            program_id: interlink_pid(),
            entries: chunk.to_vec(),
        });
        match b.request(&a.id(), request).await {
            SectorResponse::BatchAppend(r) => results.extend(r.results),
            other => panic!("unexpected response {other:?}"),
        }
    }
    assert_eq!(results.len(), cases.len() + 2);
    assert!(results[0].ok, "{:?}", results[0]);
    assert!(
        results[cases.len() + 1].ok,
        "{:?}",
        results[cases.len() + 1]
    );
    for (i, (label, case)) in cases.iter().enumerate() {
        let r = &results[i + 1];
        assert_proof_refused(r.ok, r.error_code, &format!("batch: {label}"));
        assert_nothing_stored(&a, &case.append.sector_id, label);
    }

    // The valid entries read back and open with their key.
    let read = b
        .read_log(&a.id(), interlink_pid(), &good1.append.sector_id)
        .await;
    assert_eq!(read.entries.len(), 1);
    let (opened, status) = grid_sdk::sector::sector_decrypt_and_verify(
        &read.entries[0],
        read.writers[0].as_ref(),
        &sector_key(1),
        &interlink_pid(),
        &good1.append.sector_id,
    )
    .expect("opens");
    assert_eq!(opened, m1);
    assert_eq!(status, grid_sdk::sector::SignatureStatus::Verified);
    a.shutdown().await;
    b.shutdown().await;
}

fn proof_reason(reason: &GossipRejectReason) -> bool {
    matches!(
        reason,
        GossipRejectReason::ProofMissing
            | GossipRejectReason::CiphertextMalformed
            | GossipRejectReason::CiphertextHashMismatch
            | GossipRejectReason::ProofVerificationFailed { .. }
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_proofs_in_gossip_are_not_stored() {
    let (a, b) = direct_pair([113, 114]).await;
    let topic = grid_core::program_topic(&interlink_pid());
    let mut events = a.zode.subscribe_events();
    let cases = bad_proofs();

    // B republishes (bounded) until A has processed each case: the first
    // publishes may go out before B has seen A's subscription.
    for (label, case) in &cases {
        let hex = case.append.sector_id.to_hex();
        let mut tick = 0u32;
        let result = eventually(label, || {
            tick += 1;
            if tick % 20 == 1 {
                b.zode.publish(topic.clone(), case.gossip_bytes());
            }
            let mut found = None;
            while let Ok(ev) = events.try_recv() {
                if let LogEvent::GossipSectorReceived {
                    sector_id, result, ..
                } = ev
                {
                    if sector_id == hex {
                        found = Some(result);
                    }
                }
            }
            async move { found }
        })
        .await;
        match result {
            GossipAppendResult::Rejected(reason) => {
                assert!(proof_reason(&reason), "{label}: rejected for {reason:?}")
            }
            other => panic!("{label}: {other:?}"),
        }
        assert_nothing_stored(&a, &case.append.sector_id, label);
    }

    // Control: a valid proved gossip append is stored.
    let (m, s) = message(13);
    let (blob, proof) = seal(&m, &sector_key(1), &interlink_pid(), &s);
    let good = Proved::new(s, blob, Some(proof));
    let mut tick = 0u32;
    eventually("the valid proved gossip append", || {
        tick += 1;
        if tick % 20 == 1 {
            b.zode.publish(topic.clone(), good.gossip_bytes());
        }
        async { a.stored(&good.append) }
    })
    .await;
    a.shutdown().await;
    b.shutdown().await;
}
