use crate::zid::{sector_id_for_owner, ZidDescriptor, ZidMessage};
use sha2::{Digest, Sha256};

#[test]
fn zid_program_id_deterministic() {
    let d1 = ZidDescriptor::v1();
    let d2 = ZidDescriptor::v1();
    assert_eq!(d1.program_id().expect("id1"), d2.program_id().expect("id2"));
}

#[test]
fn zid_descriptor_round_trip() {
    let original = ZidDescriptor::v1();
    let bytes = original.encode_canonical().expect("encode");
    let decoded = ZidDescriptor::decode_canonical(&bytes).expect("decode");
    assert_eq!(original, decoded);
}

#[test]
fn zid_different_versions_different_ids() {
    let d1 = ZidDescriptor::v1();
    let d2 = ZidDescriptor {
        name: "zid".into(),
        version: 2,
        proof_required: false,
        proof_system: None,
    };
    assert_ne!(d1.program_id().expect("id1"), d2.program_id().expect("id2"));
}

#[test]
fn zid_message_round_trip() {
    let msg = owner_message(1);
    let bytes = msg.encode_canonical().expect("encode");
    // The record must fit the 4 KB Groth16 bucket after the 4-byte length
    // prefix of `pad_to_bucket`.
    assert!(
        4 + bytes.len() <= 4096,
        "ZID record is {} bytes",
        bytes.len()
    );
    let decoded = ZidMessage::decode_canonical(&bytes).expect("decode");
    assert_eq!(msg, decoded);
}

#[test]
fn topic_format() {
    let desc = ZidDescriptor::v1();
    let topic = desc.topic().expect("topic");
    assert!(topic.starts_with("prog/"));
    assert_eq!(topic.len(), 5 + 64);
}

#[test]
fn zid_field_schema_matches_message_fields() {
    let schema = ZidDescriptor::field_schema();
    let keys: Vec<&str> = schema.fields.iter().map(|f| f.key.as_str()).collect();
    assert_eq!(
        keys,
        ["display_name", "owner_did", "owner_key", "timestamp_ms"]
    );
    assert!(!keys.contains(&"signature"));
}

#[test]
fn verify_owner_accepts_matching_key() {
    owner_message(1)
        .verify_owner()
        .expect("owner key matches DID");
}

#[test]
fn verify_owner_rejects_key_of_another_identity() {
    let mut msg = owner_message(1);
    msg.owner_key = owner_message(2).owner_key;
    assert!(msg.verify_owner().is_err());
}

#[test]
fn verify_owner_rejects_malformed_key_and_did() {
    let mut bad_key = owner_message(1);
    bad_key.owner_key.pop();
    assert!(bad_key.verify_owner().is_err());

    let mut bad_did = owner_message(1);
    bad_did.owner_did = "did:key:z6Mkt".into();
    assert!(bad_did.verify_owner().is_err());
}

fn owner_message(seed: u8) -> ZidMessage {
    let key = zid::testkit::derive_identity_signing_key_from_seed(
        [seed; 32],
        zid::IdentityId::new([seed; 16]),
    )
    .expect("derive identity key");
    let verifying_key = key.verifying_key();
    ZidMessage {
        owner_did: verifying_key.did(),
        owner_key: verifying_key.to_bytes(),
        display_name: Some("Alice".into()),
        timestamp_ms: 1_700_000_000_000,
    }
}

#[test]
fn owner_sector_is_the_program_store_key_hash() {
    let did = "did:zid:abc";
    let expected = Sha256::digest(format!("did/{did}").as_bytes());
    assert_eq!(sector_id_for_owner(did).as_bytes(), expected.as_slice());
    assert_ne!(sector_id_for_owner(did), sector_id_for_owner("did:zid:abd"));
}
