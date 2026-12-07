//! Channel modes: allowed modes per program, schema checks on public
//! entries, proofs only on encrypted entries.

use grid_core::{CiphertextHash, ProofSystem, SchemaHash};
use grid_crypto::SectorKey;
use grid_proof_stark::StarkShapeVerifier;

use super::*;

fn dummy_shape_proof() -> ShapeProof {
    ShapeProof {
        proof_system: ProofSystem::Stark,
        ciphertext_hash: CiphertextHash(vec![0; 48]),
        proof_bytes: vec![0; 8],
        schema_hash: SchemaHash(Vec::new()),
        size_bucket: 1024,
    }
}

/// A handler for [`chat_pid`] requiring STARK proofs on encrypted entries.
fn proved_handler(storage: &Arc<RocksStorage>) -> Handler {
    let rules = ProgramRules {
        proof_system: Some(ProofSystem::Stark),
        ..chat_rules(AllowedModes::BOTH)
    };
    let mut registry = ProofVerifierRegistry::new();
    registry.register(
        ProofSystem::Stark,
        Arc::new(StarkShapeVerifier::new().expect("verifier")),
    );
    handler_with_registry(
        storage,
        None,
        HashMap::from([(chat_pid(), rules)]),
        registry,
    )
}

/// A sealed, proved and signed encrypted append to `sector`.
fn proved_append(sector: &SectorId) -> Append {
    let sector_key = SectorKey::from_bytes([9; 32]);
    let (blob, proof) =
        grid_proof_stark::seal_and_prove(b"secret note", &sector_key, &chat_pid(), sector)
            .expect("proves");
    let mut append = Append::signed(
        &key(1),
        chat_pid(),
        sector.clone(),
        ChannelMode::Encrypted,
        &blob,
    );
    append.shape_proof = Some(proof);
    append
}

#[test]
fn mode_not_allowed_by_the_program_is_rejected() {
    let cases = [
        (
            AllowedModes::ENCRYPTED_ONLY,
            ChannelMode::Public,
            ChannelMode::Encrypted,
        ),
        (
            AllowedModes::PUBLIC_ONLY,
            ChannelMode::Encrypted,
            ChannelMode::Public,
        ),
    ];
    for (modes, refused, accepted) in cases {
        let (storage, _dir) = open_storage();
        let h = chat_handler(&storage, modes);
        let bad = Append::signed(&key(1), chat_pid(), sid(1), refused, &valid_entry(refused));
        assert_rejected_everywhere(
            &h,
            &bad,
            ErrorCode::PolicyReject,
            |r| matches!(r, GossipRejectReason::ModeNotAllowed),
            &format!("{refused} refused"),
        );
        let good = Append::signed(
            &key(1),
            chat_pid(),
            sid(1),
            accepted,
            &valid_entry(accepted),
        );
        assert_stored_everywhere(&h, &good, &format!("{accepted} accepted"));
    }
}

#[test]
fn public_entry_violating_the_schema_is_rejected() {
    let (storage, _dir) = open_storage();
    let h = chat_handler(&storage, AllowedModes::BOTH);
    #[derive(serde::Serialize)]
    struct Wrong {
        body: u32,
    }
    #[derive(serde::Serialize)]
    struct Extra<'a> {
        body: &'a str,
        extra: u32,
    }
    let cases: [(&str, Vec<u8>); 4] = [
        (
            "wrong type",
            grid_core::encode_canonical(&Wrong { body: 1 }).expect("enc"),
        ),
        (
            "undeclared field",
            grid_core::encode_canonical(&Extra {
                body: "x",
                extra: 1,
            })
            .expect("enc"),
        ),
        (
            "not a map",
            grid_core::encode_canonical(&"text").expect("enc"),
        ),
        ("not cbor", vec![0xFF, 0x00]),
    ];
    for (label, entry) in cases {
        let append = Append::signed(&key(1), chat_pid(), sid(2), ChannelMode::Public, &entry);
        assert_rejected_everywhere(
            &h,
            &append,
            ErrorCode::InvalidPayload,
            |r| matches!(r, GossipRejectReason::SchemaViolation { .. }),
            label,
        );
    }
}

#[test]
fn encrypted_entry_is_not_schema_checked() {
    let (storage, _dir) = open_storage();
    let h = chat_handler(&storage, AllowedModes::BOTH);
    let append = Append::signed(
        &key(1),
        chat_pid(),
        sid(3),
        ChannelMode::Encrypted,
        &[0xFF; 9],
    );
    assert_stored_everywhere(&h, &append, "opaque ciphertext");
}

#[test]
fn public_entry_with_a_shape_proof_is_rejected() {
    let (storage, _dir) = open_storage();
    let h = chat_handler(&storage, AllowedModes::BOTH);
    let mut append = Append::signed(&key(1), chat_pid(), sid(4), ChannelMode::Public, &note("x"));
    append.shape_proof = Some(dummy_shape_proof());
    assert_rejected_everywhere(
        &h,
        &append,
        ErrorCode::InvalidPayload,
        |r| matches!(r, GossipRejectReason::ProofNotAllowed),
        "public with proof",
    );
}

#[test]
fn encrypted_entry_without_a_required_proof_is_rejected() {
    let (storage, _dir) = open_storage();
    let rules = ProgramRules {
        proof_system: Some(ProofSystem::Stark),
        ..chat_rules(AllowedModes::BOTH)
    };
    let h = handler_with(&storage, None, HashMap::from([(chat_pid(), rules)]));
    let append = Append::signed(&key(1), chat_pid(), sid(5), ChannelMode::Encrypted, b"ct");
    assert_rejected_everywhere(
        &h,
        &append,
        ErrorCode::ProofInvalid,
        |r| matches!(r, GossipRejectReason::ProofMissing),
        "missing proof",
    );
}

#[test]
fn encrypted_entry_with_a_valid_proof_is_stored_without_proof_bytes() {
    let (storage, _dir) = open_storage();
    let h = proved_handler(&storage);
    let append = proved_append(&sid(6));
    assert_stored_everywhere(&h, &append, "valid proof");
    let stored = storage
        .get_proof(&chat_pid(), &sid(6), 0)
        .expect("read")
        .expect("proof metadata stored");
    let stored: ShapeProof = grid_core::decode_canonical(&stored).expect("decode");
    let sent = append.shape_proof.expect("proof");
    assert!(stored.proof_bytes.is_empty());
    assert_eq!(stored.ciphertext_hash, sent.ciphertext_hash);
    assert_eq!(stored.proof_system, ProofSystem::Stark);
}

#[test]
fn a_proof_claiming_no_system_on_a_stark_program_is_rejected() {
    let (storage, _dir) = open_storage();
    let h = proved_handler(&storage);
    let mut append = proved_append(&sid(7));
    if let Some(proof) = append.shape_proof.as_mut() {
        proof.proof_system = ProofSystem::None;
    }
    assert_rejected_everywhere(
        &h,
        &append,
        ErrorCode::ProofInvalid,
        |r| matches!(r, GossipRejectReason::ProofVerificationFailed { .. }),
        "proof claims None",
    );
}

#[test]
fn a_valid_proof_for_another_sector_is_rejected() {
    let (storage, _dir) = open_storage();
    let h = proved_handler(&storage);
    let proved = proved_append(&sid(8));
    let moved = Append {
        shape_proof: proved.shape_proof.clone(),
        ..Append::signed(
            &key(1),
            chat_pid(),
            sid(9),
            ChannelMode::Encrypted,
            &proved.entry,
        )
    };
    assert_rejected_everywhere(
        &h,
        &moved,
        ErrorCode::ProofInvalid,
        |r| matches!(r, GossipRejectReason::CiphertextHashMismatch),
        "proof for another sector",
    );
    let mut rehashed = moved;
    if let Some(proof) = rehashed.shape_proof.as_mut() {
        proof.ciphertext_hash =
            grid_proof_stark::ciphertext_hash(&proved.entry, &chat_pid(), &sid(9)).expect("hash");
    }
    assert_rejected_everywhere(
        &h,
        &rehashed,
        ErrorCode::ProofInvalid,
        |r| matches!(r, GossipRejectReason::ProofVerificationFailed { .. }),
        "rehashed proof for another sector",
    );
}

#[test]
fn a_malformed_ciphertext_is_rejected() {
    let (storage, _dir) = open_storage();
    let h = proved_handler(&storage);
    let proved = proved_append(&sid(10));
    let mut entry = proved.entry.clone();
    entry.pop();
    let append = Append {
        shape_proof: proved.shape_proof,
        ..Append::signed(&key(1), chat_pid(), sid(10), ChannelMode::Encrypted, &entry)
    };
    assert_rejected_everywhere(
        &h,
        &append,
        ErrorCode::ProofInvalid,
        |r| matches!(r, GossipRejectReason::CiphertextMalformed),
        "truncated blob",
    );
}

#[test]
fn encrypted_entry_with_a_proof_on_a_program_without_proofs_is_rejected() {
    let (storage, _dir) = open_storage();
    let h = chat_handler(&storage, AllowedModes::BOTH);
    let mut append = Append::signed(
        &key(1),
        chat_pid(),
        sid(11),
        ChannelMode::Encrypted,
        b"opaque",
    );
    append.shape_proof = Some(dummy_shape_proof());
    assert_rejected_everywhere(
        &h,
        &append,
        ErrorCode::InvalidPayload,
        |r| matches!(r, GossipRejectReason::ProofNotAllowed),
        "unexpected proof",
    );
}

/// A handler for [`chat_pid`] requiring STARK proofs of the Interlink
/// fixed layout on encrypted entries.
fn layout_handler(storage: &Arc<RocksStorage>) -> Handler {
    let rules = ProgramRules {
        proof_system: Some(ProofSystem::Stark),
        layout: Some(grid_programs_interlink::InterlinkDescriptor::fixed_layout()),
        ..chat_rules(AllowedModes::BOTH)
    };
    let mut registry = ProofVerifierRegistry::new();
    registry.register(
        ProofSystem::Stark,
        Arc::new(StarkShapeVerifier::new().expect("verifier")),
    );
    handler_with_registry(
        storage,
        None,
        HashMap::from([(chat_pid(), rules)]),
        registry,
    )
}

#[test]
fn layout_programs_take_record_proofs_and_reject_plain_ones() {
    use grid_programs_interlink::{ChannelId, InterlinkDescriptor, ZMessage};
    let (storage, _dir) = open_storage();
    let h = layout_handler(&storage);
    let sector_key = SectorKey::from_bytes([9; 32]);
    let msg = ZMessage {
        sender_did: key(1).fingerprint_v2().to_did(),
        channel_id: ChannelId::new(vec![1; 16]),
        content: "proved record".into(),
        timestamp_ms: 7,
    };
    let (blob, proof) = grid_proof_stark::seal_and_prove_record(
        &InterlinkDescriptor::fixed_layout(),
        &msg.to_layout_values(),
        &sector_key,
        &chat_pid(),
        &sid(12),
    )
    .expect("proves");
    let mut record = Append::signed(&key(1), chat_pid(), sid(12), ChannelMode::Encrypted, &blob);
    record.shape_proof = Some(proof);
    assert_stored_everywhere(&h, &record, "record proof");

    let plain = proved_append(&sid(13));
    assert_rejected_everywhere(
        &h,
        &plain,
        ErrorCode::ProofInvalid,
        |r| matches!(r, GossipRejectReason::ProofVerificationFailed { .. }),
        "plain proof on a layout program",
    );
}
