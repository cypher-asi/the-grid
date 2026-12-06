use crate::interlink::{
    sector_id_for_channel, sector_id_for_message, ChannelId, InterlinkDescriptor, ZMessage,
};
use grid_core::{ChannelMode, ProofSystem};

const ENC: ChannelMode = ChannelMode::Encrypted;

#[test]
fn interlink_program_id_deterministic() {
    let d1 = InterlinkDescriptor::v1();
    let d2 = InterlinkDescriptor::v1();
    assert_eq!(d1.program_id().expect("id1"), d2.program_id().expect("id2"));
}

#[test]
fn interlink_descriptor_round_trip() {
    let original = InterlinkDescriptor::v1();
    let bytes = original.encode_canonical().expect("encode");
    let decoded = InterlinkDescriptor::decode_canonical(&bytes).expect("decode");
    assert_eq!(original, decoded);
}

#[test]
fn zid_and_interlink_have_different_program_ids() {
    let zid_id = grid_programs_zid::ZidDescriptor::v1()
        .program_id()
        .expect("zid");
    let interlink_id = InterlinkDescriptor::v1().program_id().expect("interlink");
    assert_ne!(zid_id, interlink_id);
}

#[test]
fn program_topic_matches_descriptor_topic() {
    let desc = InterlinkDescriptor::v1();
    let pid = desc.program_id().expect("pid");
    assert_eq!(grid_core::program_topic(&pid), desc.topic().expect("topic"));
}

#[test]
fn channel_id_sector_deterministic() {
    let ch1 = ChannelId::from_str_id("general");
    let ch2 = ChannelId::from_str_id("general");
    assert_eq!(ch1.sector_id(ENC), ch2.sector_id(ENC));
}

#[test]
fn different_channels_different_sectors() {
    let ch1 = ChannelId::from_str_id("general");
    let ch2 = ChannelId::from_str_id("random");
    assert_ne!(ch1.sector_id(ENC), ch2.sector_id(ENC));
}

#[test]
fn sector_id_for_channel_consistency() {
    let ch = ChannelId::from_str_id("test-channel");
    let sid1 = sector_id_for_channel(&ch, ENC);
    let sid2 = ch.sector_id(ENC);
    assert_eq!(sid1.as_bytes(), sid2.as_bytes());
}

#[test]
fn zmessage_round_trip() {
    let msg = ZMessage {
        sender_did: "did:zid:sender".into(),
        channel_id: ChannelId::from_str_id("general"),
        content: "Hello, world!".into(),
        timestamp_ms: 1700000000000,
    };
    let bytes = msg.encode_canonical().expect("encode");
    let decoded = ZMessage::decode_canonical(&bytes).expect("decode");
    assert_eq!(msg, decoded);
}

#[test]
fn zmessage_size_limit() {
    let large_content = "x".repeat(100_000);
    let msg = ZMessage {
        sender_did: "did:zid:sender".into(),
        channel_id: ChannelId::from_str_id("big"),
        content: large_content,
        timestamp_ms: 0,
    };
    let result = msg.encode_canonical();
    assert!(result.is_err());
}

#[test]
fn test_channel_id_reserved() {
    let ch = ChannelId::from_str_id(crate::interlink::TEST_CHANNEL_ID);
    assert_eq!(ch.as_bytes(), b"INTERLINK-MAIN");
    let _ = ch.sector_id(ENC);
}

#[test]
fn sector_id_for_message_deterministic() {
    let ch = ChannelId::from_str_id("general");
    let s1 = sector_id_for_message(&ch, ENC, 1700000000000, "did:zid:sender");
    let s2 = sector_id_for_message(&ch, ENC, 1700000000000, "did:zid:sender");
    assert_eq!(s1, s2);
}

#[test]
fn sector_id_for_message_differs_by_timestamp() {
    let ch = ChannelId::from_str_id("general");
    let s1 = sector_id_for_message(&ch, ENC, 1700000000000, "did:zid:sender");
    let s2 = sector_id_for_message(&ch, ENC, 1700000000001, "did:zid:sender");
    assert_ne!(s1, s2);
}

#[test]
fn sector_id_for_message_differs_by_sender() {
    let ch = ChannelId::from_str_id("general");
    let s1 = sector_id_for_message(&ch, ENC, 1700000000000, "did:zid:alice");
    let s2 = sector_id_for_message(&ch, ENC, 1700000000000, "did:zid:bob");
    assert_ne!(s1, s2);
}

#[test]
fn sector_id_for_message_differs_by_channel() {
    let ch1 = ChannelId::from_str_id("general");
    let ch2 = ChannelId::from_str_id("random");
    let s1 = sector_id_for_message(&ch1, ENC, 1700000000000, "did:zid:sender");
    let s2 = sector_id_for_message(&ch2, ENC, 1700000000000, "did:zid:sender");
    assert_ne!(s1, s2);
}

#[test]
fn sector_id_for_message_differs_from_channel_sector() {
    let ch = ChannelId::from_str_id("general");
    let channel_sid = sector_id_for_channel(&ch, ENC);
    let msg_sid = sector_id_for_message(&ch, ENC, 0, "");
    assert_ne!(channel_sid, msg_sid);
}

#[test]
fn zmessage_empty_content() {
    let msg = ZMessage {
        sender_did: "did:zid:sender".into(),
        channel_id: ChannelId::new(vec![1, 2, 3]),
        content: String::new(),
        timestamp_ms: 42,
    };
    let bytes = msg.encode_canonical().expect("encode");
    let decoded = ZMessage::decode_canonical(&bytes).expect("decode");
    assert_eq!(msg, decoded);
}

#[test]
fn interlink_field_schema_matches_message_fields() {
    let schema = InterlinkDescriptor::field_schema();
    let keys: Vec<&str> = schema.fields.iter().map(|f| f.key.as_str()).collect();
    assert_eq!(
        keys,
        ["channel_id", "content", "sender_did", "timestamp_ms"]
    );
    assert!(schema.fields.iter().all(|f| !f.optional));
}

#[test]
fn zmessage_encoding_has_exactly_the_schema_fields() {
    let msg = ZMessage {
        sender_did: "did:zid:sender".into(),
        channel_id: ChannelId::from_str_id("general"),
        content: "hi".into(),
        timestamp_ms: 1,
    };
    let bytes = msg.encode_canonical().expect("encode");
    let value: ciborium::Value = ciborium::from_reader(bytes.as_slice()).expect("cbor");
    let map = value.as_map().expect("map");
    let mut keys: Vec<&str> = map
        .iter()
        .map(|(k, _)| k.as_text().expect("text key"))
        .collect();
    keys.sort_unstable();
    let schema = InterlinkDescriptor::field_schema();
    let mut schema_keys: Vec<&str> = schema.fields.iter().map(|f| f.key.as_str()).collect();
    schema_keys.sort_unstable();
    assert_eq!(keys, schema_keys);
}

#[test]
fn interlink_v2_descriptor_has_proof_system() {
    let desc = InterlinkDescriptor::v2();
    assert_eq!(desc.proof_system, Some(ProofSystem::Groth16));
}

#[test]
fn channel_sector_differs_by_mode() {
    let ch = ChannelId::from_str_id("general");
    assert_ne!(
        sector_id_for_channel(&ch, ChannelMode::Encrypted),
        sector_id_for_channel(&ch, ChannelMode::Public)
    );
    assert_eq!(
        ch.sector_id(ChannelMode::Public),
        sector_id_for_channel(&ch, ChannelMode::Public)
    );
}

#[test]
fn message_sector_differs_by_mode() {
    let ch = ChannelId::from_str_id("general");
    let enc = sector_id_for_message(&ch, ChannelMode::Encrypted, 1, "did:zid:a");
    let public = sector_id_for_message(&ch, ChannelMode::Public, 1, "did:zid:a");
    assert_ne!(enc, public);
}
