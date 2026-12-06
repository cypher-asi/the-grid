use super::*;
use crate::{decode_canonical, encode_canonical};

fn sample_shape_proof() -> ShapeProof {
    ShapeProof {
        proof_system: ProofSystem::Groth16,
        ciphertext_hash: CiphertextHash(vec![0xAA; 32]),
        proof_bytes: vec![0xBB; 128],
        schema_hash: SchemaHash(vec![0xCC; 32]),
        size_bucket: 4096,
    }
}

fn sample_writer() -> WriterSignature {
    WriterSignature {
        key: vec![0x01; 2593],
        signature: vec![0x02; 4628],
    }
}

#[test]
fn shape_proof_serialization_round_trip() {
    let proof = sample_shape_proof();
    let bytes = encode_canonical(&proof).expect("encode");
    let decoded: ShapeProof = decode_canonical(&bytes).expect("decode");
    assert_eq!(proof, decoded);
}

#[test]
fn sector_append_request_with_proof_round_trip() {
    let req = SectorAppendRequest {
        program_id: ProgramId::from([1u8; 32]),
        sector_id: SectorId::from_bytes(vec![2u8; 16]),
        entry: b"payload".to_vec(),
        shape_proof: Some(sample_shape_proof()),
        mode: ChannelMode::Encrypted,
        writer: Some(sample_writer()),
    };
    let bytes = encode_canonical(&req).expect("encode");
    let decoded: SectorAppendRequest = decode_canonical(&bytes).expect("decode");
    assert_eq!(req, decoded);
    assert!(decoded.shape_proof.is_some());
}

#[test]
fn sector_append_request_without_proof_round_trip() {
    let req = SectorAppendRequest {
        program_id: ProgramId::from([3u8; 32]),
        sector_id: SectorId::from_bytes(vec![4u8; 16]),
        entry: b"no proof".to_vec(),
        shape_proof: None,
        mode: ChannelMode::Public,
        writer: None,
    };
    let bytes = encode_canonical(&req).expect("encode");
    let decoded: SectorAppendRequest = decode_canonical(&bytes).expect("decode");
    assert_eq!(req, decoded);
    assert!(decoded.shape_proof.is_none());
}

#[test]
fn gossip_with_proof_round_trip() {
    let gossip = GossipSectorAppend {
        program_id: ProgramId::from([5u8; 32]),
        sector_id: SectorId::from_bytes(vec![6u8; 16]),
        index: 42,
        payload: b"gossip payload".to_vec(),
        shape_proof: Some(sample_shape_proof()),
        mode: ChannelMode::Encrypted,
        writer: Some(sample_writer()),
    };
    let bytes = encode_canonical(&gossip).expect("encode");
    let decoded: GossipSectorAppend = decode_canonical(&bytes).expect("decode");
    assert_eq!(gossip, decoded);
    assert!(decoded.shape_proof.is_some());
}

#[test]
fn hash_newtype_equality_compares_bytes_and_length() {
    let hash = CiphertextHash(vec![0xAA; 32]);
    assert_eq!(hash, CiphertextHash(vec![0xAA; 32]));
    assert_ne!(hash, CiphertextHash(vec![0xAB; 32]));
    assert_ne!(hash, CiphertextHash(vec![0xAA; 31]));
    assert_ne!(SchemaHash(vec![]), SchemaHash(vec![0]));
}

#[test]
fn batch_entry_and_read_log_with_writers_round_trip() {
    let entry = SectorBatchAppendEntry {
        sector_id: SectorId::from_bytes(vec![7u8; 32]),
        entry: b"batch".to_vec(),
        shape_proof: None,
        mode: ChannelMode::Public,
        writer: Some(sample_writer()),
    };
    let bytes = encode_canonical(&entry).expect("encode");
    assert_eq!(
        decode_canonical::<SectorBatchAppendEntry>(&bytes).expect("decode"),
        entry
    );

    let resp = SectorReadLogResponse {
        entries: vec![serde_bytes::ByteBuf::from(b"a".to_vec()); 2],
        writers: vec![Some(sample_writer()), None],
        error_code: None,
    };
    let bytes = encode_canonical(&resp).expect("encode");
    assert_eq!(
        decode_canonical::<SectorReadLogResponse>(&bytes).expect("decode"),
        resp
    );
}

#[test]
fn append_request_with_unknown_mode_is_rejected() {
    let req = SectorAppendRequest {
        program_id: ProgramId::from([1u8; 32]),
        sector_id: SectorId::from_bytes(vec![2u8; 32]),
        entry: b"x".to_vec(),
        shape_proof: None,
        mode: ChannelMode::Public,
        writer: None,
    };
    let mut bytes = encode_canonical(&req).expect("encode");
    let mode_byte = bytes
        .iter()
        .rposition(|b| *b == ChannelMode::Public.as_u8())
        .expect("mode byte");
    bytes[mode_byte] = 3;
    assert!(decode_canonical::<SectorAppendRequest>(&bytes).is_err());
}
