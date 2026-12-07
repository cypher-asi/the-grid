use crate::zid::{sector_id_for_owner, ZidDescriptor, ZidMessage};
use ::zid::testkit::derive_identity_signing_key_from_seed;
use ::zid::IdentityId;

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
    let msg = ZidMessage {
        owner_did: "did:zid:abc".into(),
        display_name: Some("Alice".into()),
        owner_key: vec![1, 2, 3],
        timestamp_ms: 1700000000000,
    };
    let bytes = msg.encode_canonical().expect("encode");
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

fn record_for(seed: u8) -> ZidMessage {
    let key = derive_identity_signing_key_from_seed(&[seed; 32], IdentityId::new([seed; 16]))
        .expect("identity key");
    ZidMessage {
        owner_did: key.did(),
        display_name: Some("Alice".into()),
        owner_key: key.verifying_key().to_bytes(),
        timestamp_ms: 1,
    }
}

#[test]
fn verify_owner_accepts_the_matching_key() {
    record_for(1).verify_owner().expect("owner");
}

/// The historical DID still addresses the original owner sector.
#[test]
fn legacy_owner_did_matches_only_its_original_key() {
    let mut record = record_for(1);
    let key = ::zid::IdentityVerifyingKey::from_bytes(&record.owner_key).unwrap();
    record.owner_did = key.fingerprint_v2().to_did();
    let bytes = record.encode_canonical().unwrap();
    ZidMessage::decode_canonical(&bytes)
        .unwrap()
        .verify_owner()
        .unwrap();
    record.owner_key = record_for(2).owner_key;
    assert!(record.verify_owner().is_err());
}

#[test]
fn verify_owner_rejects_another_key_bad_key_and_bad_did() {
    let mut other = record_for(1);
    other.owner_key = record_for(2).owner_key;
    assert!(other.verify_owner().is_err());
    let mut bad_key = record_for(1);
    bad_key.owner_key.truncate(10);
    assert!(bad_key.verify_owner().is_err());
    let mut bad_did = record_for(1);
    bad_did.owner_did = "did:key:z6Mk".into();
    assert!(bad_did.verify_owner().is_err());
}

#[test]
fn record_fits_in_a_4k_bucket_and_matches_the_schema() {
    let bytes = record_for(1).encode_canonical().expect("encode");
    assert!(bytes.len() + 4 <= 4096, "record is {} bytes", bytes.len());
    ZidDescriptor::field_schema()
        .fields
        .iter()
        .for_each(|f| assert!(f.key != "signature"));
}

#[test]
fn owner_sector_is_per_did() {
    assert_ne!(
        sector_id_for_owner("did:zid:a"),
        sector_id_for_owner("did:zid:b")
    );
    assert_eq!(
        sector_id_for_owner("did:zid:a"),
        sector_id_for_owner("did:zid:a")
    );
}
