//! Channel modes: allowed modes per program, schema checks on public
//! entries, proofs only on encrypted entries.

use grid_core::{CiphertextHash, ProofSystem, SchemaHash};

use super::*;

fn dummy_shape_proof() -> ShapeProof {
    ShapeProof {
        proof_system: ProofSystem::Groth16,
        ciphertext_hash: CiphertextHash(vec![0; 32]),
        proof_bytes: vec![0; 8],
        schema_hash: SchemaHash(vec![0; 32]),
        size_bucket: 1024,
    }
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
        proof_system: Some(ProofSystem::Groth16),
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
