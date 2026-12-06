use serde::{Deserialize, Serialize};

pub type ZoneId = u32;
pub type EpochId = u64;

/// Length of commitments and nullifiers: 12 KoalaBear elements.
pub const DIGEST_LEN: usize = 48;

/// A note commitment: `C = H_NOTE([value, r], owner_pk)`, Poseidon2 over
/// KoalaBear (`grid_proof_stark::spend`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NoteCommitment(#[serde(with = "serde_bytes")] pub [u8; DIGEST_LEN]);

/// A nullifier: `N = H_NULL(spend_secret, C)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Nullifier(#[serde(with = "serde_bytes")] pub [u8; DIGEST_LEN]);

impl AsRef<[u8]> for Nullifier {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for NoteCommitment {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// An output note in a spend transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoteOutput {
    pub commitment: NoteCommitment,
    #[serde(with = "serde_bytes")]
    pub encrypted_data: Vec<u8>,
}

/// A spend transaction with its STARK spend proof.
///
/// The proof's public values are this transaction's own `input_commitment`,
/// `nullifier` and output commitments (exactly two outputs); a hash of the
/// outputs' `encrypted_data` is bound into its transcript.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpendTransaction {
    pub input_commitment: NoteCommitment,
    pub nullifier: Nullifier,
    pub outputs: Vec<NoteOutput>,
    #[serde(with = "serde_bytes")]
    pub proof: Vec<u8>,
}

/// Domain tag prefixed to the block hash in a proposer signature.
pub const PROPOSAL_DOMAIN: &[u8] = b"zephyr:v1:proposal";
/// Domain tag prefixed to the block hash in a vote signature. Certificate
/// signatures are vote signatures, so they verify under this tag too.
pub const VOTE_DOMAIN: &[u8] = b"zephyr:v1:vote";

/// A validator in the global pool.
///
/// `validator_id` is the validator's node id: the 32-byte fingerprint of
/// its ML-DSA-87 verifying key. Signed messages carry the full key, which
/// must fingerprint to this id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorInfo {
    #[serde(with = "serde_bytes")]
    pub validator_id: [u8; 32],
    pub p2p_endpoint: String,
}

/// Header of a finalized block in a zone chain.
///
/// `block_hash = SHA-256(canonical(BlockHeader))` — since `parent_hash` is in
/// the header, the hash inherently chains blocks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeader {
    pub zone_id: ZoneId,
    pub epoch: EpochId,
    pub height: u64,
    #[serde(with = "serde_bytes")]
    pub parent_hash: [u8; 32],
    #[serde(with = "serde_bytes")]
    pub transactions_root: [u8; 32],
    pub timestamp_ms: u64,
    #[serde(with = "serde_bytes")]
    pub proposer_id: [u8; 32],
}

/// A block proposed by a committee leader.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    pub header: BlockHeader,
    pub transactions: Vec<SpendTransaction>,
    #[serde(with = "serde_bytes")]
    pub block_hash: [u8; 32],
    /// The proposer's ML-DSA-87 verifying key; fingerprints to
    /// `header.proposer_id`.
    #[serde(with = "serde_bytes")]
    pub proposer_pk: Vec<u8>,
    /// ML-DSA-87 signature over `PROPOSAL_DOMAIN || block_hash`.
    #[serde(with = "serde_bytes")]
    pub proposer_sig: Vec<u8>,
}

/// A vote on a block proposal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockVote {
    pub zone_id: ZoneId,
    pub epoch: EpochId,
    #[serde(with = "serde_bytes")]
    pub block_hash: [u8; 32],
    #[serde(with = "serde_bytes")]
    pub voter_id: [u8; 32],
    /// The voter's ML-DSA-87 verifying key; fingerprints to `voter_id`.
    #[serde(with = "serde_bytes")]
    pub voter_pk: Vec<u8>,
    /// ML-DSA-87 signature over `VOTE_DOMAIN || block_hash`.
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

/// A finality certificate for a block. The certified `block_hash` is the new zone head.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalityCertificate {
    pub zone_id: ZoneId,
    pub epoch: EpochId,
    pub height: u64,
    #[serde(with = "serde_bytes")]
    pub parent_hash: [u8; 32],
    #[serde(with = "serde_bytes")]
    pub block_hash: [u8; 32],
    pub signatures: Vec<CertSignature>,
}

/// A validator's vote signature in a finality certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertSignature {
    #[serde(with = "serde_bytes")]
    pub validator_id: [u8; 32],
    /// The validator's ML-DSA-87 verifying key; fingerprints to
    /// `validator_id`.
    #[serde(with = "serde_bytes")]
    pub public_key: Vec<u8>,
    /// ML-DSA-87 signature over `VOTE_DOMAIN || block_hash`.
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}
