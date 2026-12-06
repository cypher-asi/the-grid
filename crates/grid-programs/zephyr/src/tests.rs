use crate::*;

#[test]
fn zone_descriptor_program_id_is_deterministic() {
    let d1 = ZephyrZoneDescriptor::new(42);
    let d2 = ZephyrZoneDescriptor::new(42);
    assert_eq!(d1.program_id().unwrap(), d2.program_id().unwrap());
}

#[test]
fn different_zones_produce_different_program_ids() {
    let d1 = ZephyrZoneDescriptor::new(0);
    let d2 = ZephyrZoneDescriptor::new(1);
    assert_ne!(d1.program_id().unwrap(), d2.program_id().unwrap());
}

#[test]
fn global_descriptor_program_id_is_deterministic() {
    let d1 = ZephyrGlobalDescriptor::new();
    let d2 = ZephyrGlobalDescriptor::new();
    assert_eq!(d1.program_id().unwrap(), d2.program_id().unwrap());
}

#[test]
fn spend_descriptor_defaults_to_stark() {
    let d = ZephyrSpendDescriptor::new();
    assert_eq!(d.proof_system, grid_core::ProofSystem::Stark);
}

#[test]
fn descriptor_cbor_round_trip() {
    let original = ZephyrZoneDescriptor::new(99);
    let bytes = original.encode_canonical().unwrap();
    let decoded = ZephyrZoneDescriptor::decode_canonical(&bytes).unwrap();
    assert_eq!(original, decoded);
}

#[test]
fn global_descriptor_cbor_round_trip() {
    let original = ZephyrGlobalDescriptor::new();
    let bytes = original.encode_canonical().unwrap();
    let decoded = ZephyrGlobalDescriptor::decode_canonical(&bytes).unwrap();
    assert_eq!(original, decoded);
}

#[test]
fn spend_descriptor_cbor_round_trip() {
    let original = ZephyrSpendDescriptor::new();
    let bytes = original.encode_canonical().unwrap();
    let decoded = ZephyrSpendDescriptor::decode_canonical(&bytes).unwrap();
    assert_eq!(original, decoded);
}

#[test]
fn validator_descriptor_cbor_round_trip() {
    let original = ZephyrValidatorDescriptor::new();
    let bytes = original.encode_canonical().unwrap();
    let decoded = ZephyrValidatorDescriptor::decode_canonical(&bytes).unwrap();
    assert_eq!(original, decoded);
}

#[test]
fn zone_descriptor_topic_format() {
    let d = ZephyrZoneDescriptor::new(0);
    let topic = d.topic().unwrap();
    assert!(topic.starts_with("prog/"));
    assert_eq!(topic.len(), 5 + 64);
}

#[test]
fn types_cbor_round_trip() {
    let nullifier = Nullifier([0xAB; 48]);
    let bytes = grid_core::encode_canonical(&nullifier).unwrap();
    let decoded: Nullifier = grid_core::decode_canonical(&bytes).unwrap();
    assert_eq!(nullifier, decoded);

    let commitment = NoteCommitment([0xCD; 48]);
    let bytes = grid_core::encode_canonical(&commitment).unwrap();
    let decoded: NoteCommitment = grid_core::decode_canonical(&bytes).unwrap();
    assert_eq!(commitment, decoded);
}

#[test]
fn spend_transaction_cbor_round_trip() {
    let tx = SpendTransaction {
        input_commitment: NoteCommitment([1; 48]),
        nullifier: Nullifier([2; 48]),
        outputs: vec![NoteOutput {
            commitment: NoteCommitment([3; 48]),
            encrypted_data: vec![4, 5, 6],
        }],
        proof: vec![7, 8, 9],
    };
    let bytes = grid_core::encode_canonical(&tx).unwrap();
    let decoded: SpendTransaction = grid_core::decode_canonical(&bytes).unwrap();
    assert_eq!(tx, decoded);
}

#[test]
fn block_cbor_round_trip() {
    let block = Block {
        header: BlockHeader {
            zone_id: 42,
            epoch: 1,
            height: 0,
            parent_hash: [0; 32],
            transactions_root: [0xAA; 32],
            timestamp_ms: 1_700_000_000_000,
            proposer_id: [3; 32],
        },
        transactions: vec![],
        block_hash: [2; 32],
        proposer_pk: vec![6; 2592],
        proposer_sig: vec![4, 5],
    };
    let bytes = grid_core::encode_canonical(&block).unwrap();
    let decoded: Block = grid_core::decode_canonical(&bytes).unwrap();
    assert_eq!(block, decoded);
}

#[test]
fn finality_certificate_cbor_round_trip() {
    let cert = FinalityCertificate {
        zone_id: 10,
        epoch: 5,
        height: 0,
        parent_hash: [0xAA; 32],
        block_hash: [0xCC; 32],
        signatures: vec![CertSignature {
            validator_id: [0xDD; 32],
            public_key: vec![0xAB; 2592],
            signature: vec![0xEE, 0xFF],
        }],
    };
    let bytes = grid_core::encode_canonical(&cert).unwrap();
    let decoded: FinalityCertificate = grid_core::decode_canonical(&bytes).unwrap();
    assert_eq!(cert, decoded);
}

#[test]
fn vote_cbor_round_trip() {
    let vote = BlockVote {
        zone_id: 3,
        epoch: 7,
        block_hash: [0x11; 32],
        voter_id: [0x22; 32],
        voter_pk: vec![0x33; 2592],
        signature: vec![0x44; 4627],
    };
    let msg = ZephyrConsensusMessage::Vote(vote);
    let bytes = grid_core::encode_canonical(&msg).unwrap();
    let decoded: ZephyrConsensusMessage = grid_core::decode_canonical(&bytes).unwrap();
    assert_eq!(msg, decoded);
}

#[test]
fn signing_domains_are_distinct() {
    assert_eq!(PROPOSAL_DOMAIN, b"zephyr:v1:proposal");
    assert_eq!(VOTE_DOMAIN, b"zephyr:v1:vote");
    assert_ne!(PROPOSAL_DOMAIN, VOTE_DOMAIN);
}

#[test]
fn zone_message_cbor_round_trip() {
    let tx = SpendTransaction {
        input_commitment: NoteCommitment([0; 48]),
        nullifier: Nullifier([0x11; 48]),
        outputs: vec![],
        proof: vec![],
    };
    let msg = ZephyrZoneMessage::SubmitSpend(tx);
    let bytes = grid_core::encode_canonical(&msg).unwrap();
    let decoded: ZephyrZoneMessage = grid_core::decode_canonical(&bytes).unwrap();
    assert_eq!(msg, decoded);
}

#[test]
fn consensus_message_cbor_round_trip() {
    let msg = ZephyrConsensusMessage::Reject(SpendReject {
        nullifier: Nullifier([0x11; 48]),
        reason: RejectReason::DuplicateNullifier,
    });
    let bytes = grid_core::encode_canonical(&msg).unwrap();
    let decoded: ZephyrConsensusMessage = grid_core::decode_canonical(&bytes).unwrap();
    assert_eq!(msg, decoded);
}

#[test]
fn consensus_descriptor_cbor_round_trip() {
    let original = ZephyrConsensusDescriptor::new(42);
    let bytes = original.encode_canonical().unwrap();
    let decoded = ZephyrConsensusDescriptor::decode_canonical(&bytes).unwrap();
    assert_eq!(original, decoded);
}

#[test]
fn consensus_descriptor_distinct_from_zone() {
    let zone = ZephyrZoneDescriptor::new(0);
    let consensus = ZephyrConsensusDescriptor::new(0);
    assert_ne!(
        zone.program_id().unwrap(),
        consensus.program_id().unwrap(),
        "zone and consensus descriptors for the same zone_id must have distinct program IDs"
    );
}

#[test]
fn global_message_cbor_round_trip() {
    let msg = ZephyrGlobalMessage::EpochAnnounce(EpochAnnouncement {
        epoch: 42,
        randomness_seed: [0xFF; 32],
        start_time_ms: 1_700_000_000_000,
    });
    let bytes = grid_core::encode_canonical(&msg).unwrap();
    let decoded: ZephyrGlobalMessage = grid_core::decode_canonical(&bytes).unwrap();
    assert_eq!(msg, decoded);
}

#[test]
fn validator_info_cbor_round_trip() {
    let info = ValidatorInfo {
        validator_id: [1; 32],
        p2p_endpoint: "/ip4/127.0.0.1/tcp/4001".to_owned(),
    };
    let bytes = grid_core::encode_canonical(&info).unwrap();
    let decoded: ValidatorInfo = grid_core::decode_canonical(&bytes).unwrap();
    assert_eq!(info, decoded);
}
