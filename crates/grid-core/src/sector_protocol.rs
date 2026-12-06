use std::ops::Deref;

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::writer::WriterSignature;
use crate::{ChannelMode, ErrorCode, ProgramId, ProofSystem, SectorId};

/// Maximum entries in a single batch request (append, log length) and in
/// one read-log page.
pub const MAX_BATCH_ENTRIES: usize = 64;

/// Maximum bytes a batch append may carry: every entry, shape proof and
/// writer signature counted ([`SectorBatchAppendEntry::payload_bytes`]).
///
/// 3.5 MiB leaves room for framing under the 4 MiB z2z `MAX_MESSAGE`. A
/// STARK-proved entry costs about 340 KiB (proof, blob and writer), so about
/// 10 proved entries fit in one batch.
pub const MAX_BATCH_PAYLOAD_BYTES: usize = 3584 * 1024;

/// Largest accepted `ShapeProof::proof_bytes`, checked before the proof is
/// decoded. STARK shape proofs measure 320 to 326 KiB (p5-shape-b, with the
/// range and layout columns); this allows about 23% on top.
pub const MAX_SHAPE_PROOF_BYTES: usize = 400 * 1024;

// ---------------------------------------------------------------------------
// Newtype wrappers for ShapeProof hash fields
// ---------------------------------------------------------------------------

macro_rules! define_hash_newtype {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        ///
        /// Compared in constant time (for equal lengths; the length itself is
        /// not secret).
        #[derive(Debug, Clone, Eq, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(#[serde(with = "serde_bytes")] pub Vec<u8>);

        impl ConstantTimeEq for $name {
            fn ct_eq(&self, other: &Self) -> subtle::Choice {
                self.0.as_slice().ct_eq(other.0.as_slice())
            }
        }

        impl PartialEq for $name {
            fn eq(&self, other: &Self) -> bool {
                self.ct_eq(other).into()
            }
        }

        // Hashes exactly the bytes that `PartialEq` compares, so `a == b`
        // implies equal hashes.
        impl std::hash::Hash for $name {
            fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
                self.0.hash(state);
            }
        }

        impl Deref for $name {
            type Target = [u8];
            fn deref(&self) -> &[u8] {
                &self.0
            }
        }

        impl AsRef<[u8]> for $name {
            fn as_ref(&self) -> &[u8] {
                &self.0
            }
        }

        impl From<Vec<u8>> for $name {
            fn from(v: Vec<u8>) -> Self {
                Self(v)
            }
        }
    };
}

define_hash_newtype!(
    /// Poseidon2 hash of a sealed entry and its program and sector ids — the
    /// 48-byte binding anchor of a STARK shape proof.
    CiphertextHash
);

define_hash_newtype!(
    /// `SHA-256(canonical_cbor(schema))` — 32-byte schema identifier.
    SchemaHash
);

// ---------------------------------------------------------------------------
// Shape proof — binds ZK proof to stored ciphertext
// ---------------------------------------------------------------------------

/// A shape proof attesting that an encrypted entry is a well-formed
/// encryption, under some key, bound to its program and sector.
///
/// The verifier recomputes every public input from the entry and the
/// request; the fields here only have to agree with it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShapeProof {
    pub proof_system: ProofSystem,
    /// 48 bytes. The binding anchor: the zode hashes the received entry
    /// with the program and sector ids itself and checks equality.
    pub ciphertext_hash: CiphertextHash,
    /// STARK proof bytes, at most [`MAX_SHAPE_PROOF_BYTES`]. Zodes verify a
    /// proof on ingest and store it with these bytes emptied.
    #[serde(with = "serde_bytes")]
    pub proof_bytes: Vec<u8>,
    /// Hash of the schema the proof shows the plaintext conforms to; empty
    /// when the statement proves no schema.
    pub schema_hash: SchemaHash,
    /// Nominal plaintext bucket (1024 or 4096); must match the entry size.
    pub size_bucket: u32,
}

// ---------------------------------------------------------------------------
// Top-level request / response enums
// ---------------------------------------------------------------------------

/// Client → Zode: sector request sent over `/grid/sector/1.0.0`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SectorRequest {
    Append(SectorAppendRequest),
    ReadLog(SectorReadLogRequest),
    LogLength(SectorLogLengthRequest),
    BatchAppend(SectorBatchAppendRequest),
    BatchLogLength(SectorBatchLogLengthRequest),
    KvGet(KvGetRequest),
    KvPut(KvPutRequest),
    KvDelete(KvDeleteRequest),
    KvContains(KvContainsRequest),
    KvPrefixScan(KvPrefixScanRequest),
}

/// Zode → Client: sector response sent over `/grid/sector/1.0.0`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SectorResponse {
    Append(SectorAppendResponse),
    ReadLog(SectorReadLogResponse),
    LogLength(SectorLogLengthResponse),
    BatchAppend(SectorBatchAppendResponse),
    BatchLogLength(SectorBatchLogLengthResponse),
    KvGet(KvGetResponse),
    KvPut(KvPutResponse),
    KvDelete(KvDeleteResponse),
    KvContains(KvContainsResponse),
    KvPrefixScan(KvPrefixScanResponse),
}

// ---------------------------------------------------------------------------
// Append
// ---------------------------------------------------------------------------

/// Append a single entry to a sector log.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SectorAppendRequest {
    pub program_id: ProgramId,
    pub sector_id: SectorId,
    #[serde(with = "serde_bytes")]
    pub entry: Vec<u8>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub shape_proof: Option<ShapeProof>,
    /// Encrypted or public; bound into the writer signature.
    pub mode: ChannelMode,
    /// ML-DSA-87 writer signature. Required for every append from the
    /// network, RPC or gossip; in-process services may omit it.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub writer: Option<WriterSignature>,
}

/// Response to a sector append.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SectorAppendResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub index: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub error_code: Option<ErrorCode>,
}

// ---------------------------------------------------------------------------
// ReadLog
// ---------------------------------------------------------------------------

/// Read entries from a sector log.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SectorReadLogRequest {
    pub program_id: ProgramId,
    pub sector_id: SectorId,
    pub from_index: u64,
    pub max_entries: u32,
}

/// Response to a sector read-log request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SectorReadLogResponse {
    pub entries: Vec<serde_bytes::ByteBuf>,
    /// Writer of each entry, parallel to `entries`. Empty when no returned
    /// entry has a writer.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub writers: Vec<Option<WriterSignature>>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub error_code: Option<ErrorCode>,
}

// ---------------------------------------------------------------------------
// LogLength
// ---------------------------------------------------------------------------

/// Query the length of a sector log.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SectorLogLengthRequest {
    pub program_id: ProgramId,
    pub sector_id: SectorId,
}

/// Response to a sector log-length query.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SectorLogLengthResponse {
    pub length: u64,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub error_code: Option<ErrorCode>,
}

// ---------------------------------------------------------------------------
// BatchAppend
// ---------------------------------------------------------------------------

/// One entry in a batch append request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SectorBatchAppendEntry {
    pub sector_id: SectorId,
    #[serde(with = "serde_bytes")]
    pub entry: Vec<u8>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub shape_proof: Option<ShapeProof>,
    /// Encrypted or public; bound into the writer signature.
    pub mode: ChannelMode,
    /// ML-DSA-87 writer signature. Required for every append from the
    /// network, RPC or gossip; in-process services may omit it.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub writer: Option<WriterSignature>,
}

impl SectorBatchAppendEntry {
    /// Bytes this entry carries: the entry, its proof bytes and its writer
    /// key and signature.
    pub fn payload_bytes(&self) -> usize {
        let proof = self.shape_proof.as_ref().map_or(0, |p| p.proof_bytes.len());
        let writer = self
            .writer
            .as_ref()
            .map_or(0, |w| w.key.len() + w.signature.len());
        self.entry.len() + proof + writer
    }
}

/// Batch append: multiple entries to different sectors under one program.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SectorBatchAppendRequest {
    pub program_id: ProgramId,
    pub entries: Vec<SectorBatchAppendEntry>,
}

/// Per-entry result in a batch append response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SectorAppendResult {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub index: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub error_code: Option<ErrorCode>,
}

/// Response to a batch append.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SectorBatchAppendResponse {
    pub results: Vec<SectorAppendResult>,
}

// ---------------------------------------------------------------------------
// BatchLogLength
// ---------------------------------------------------------------------------

/// Batch log-length query.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SectorBatchLogLengthRequest {
    pub program_id: ProgramId,
    pub sector_ids: Vec<SectorId>,
}

/// Per-sector result in a batch log-length response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SectorLogLengthResult {
    pub length: u64,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub error_code: Option<ErrorCode>,
}

/// Response to a batch log-length query.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SectorBatchLogLengthResponse {
    pub results: Vec<SectorLogLengthResult>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub error_code: Option<ErrorCode>,
}

// ---------------------------------------------------------------------------
// Key-Value (service-local index)
// ---------------------------------------------------------------------------

/// Get a value by key from the service KV store.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KvGetRequest {
    pub program_id: ProgramId,
    #[serde(with = "serde_bytes")]
    pub key: Vec<u8>,
}

/// Response to a KV get.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KvGetResponse {
    #[serde(with = "serde_bytes", skip_serializing_if = "Option::is_none", default)]
    pub value: Option<Vec<u8>>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub error_code: Option<ErrorCode>,
}

/// Put a value by key into the service KV store.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KvPutRequest {
    pub program_id: ProgramId,
    #[serde(with = "serde_bytes")]
    pub key: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub value: Vec<u8>,
}

/// Response to a KV put.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KvPutResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub error_code: Option<ErrorCode>,
}

/// Delete a key from the service KV store.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KvDeleteRequest {
    pub program_id: ProgramId,
    #[serde(with = "serde_bytes")]
    pub key: Vec<u8>,
}

/// Response to a KV delete.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KvDeleteResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub error_code: Option<ErrorCode>,
}

/// Check if a key exists in the service KV store.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KvContainsRequest {
    pub program_id: ProgramId,
    #[serde(with = "serde_bytes")]
    pub key: Vec<u8>,
}

/// Response to a KV contains check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KvContainsResponse {
    pub exists: bool,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub error_code: Option<ErrorCode>,
}

/// A key-value pair returned by prefix scan.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KvEntry {
    #[serde(with = "serde_bytes")]
    pub key: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub value: Vec<u8>,
}

/// Scan the service KV store for keys matching a prefix.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KvPrefixScanRequest {
    pub program_id: ProgramId,
    #[serde(with = "serde_bytes")]
    pub prefix: Vec<u8>,
    pub max_entries: u32,
}

/// Response to a KV prefix scan.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KvPrefixScanResponse {
    pub entries: Vec<KvEntry>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub error_code: Option<ErrorCode>,
}

// ---------------------------------------------------------------------------
// Gossip
// ---------------------------------------------------------------------------

/// Lightweight sector append announcement for GossipSub propagation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GossipSectorAppend {
    pub program_id: ProgramId,
    pub sector_id: SectorId,
    pub index: u64,
    #[serde(with = "serde_bytes")]
    pub payload: Vec<u8>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub shape_proof: Option<ShapeProof>,
    /// Encrypted or public; bound into the writer signature.
    pub mode: ChannelMode,
    /// ML-DSA-87 writer signature. Required for every append from the
    /// network, RPC or gossip; in-process services may omit it.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub writer: Option<WriterSignature>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{decode_canonical, encode_canonical};

    fn sample_shape_proof() -> ShapeProof {
        ShapeProof {
            proof_system: ProofSystem::Stark,
            ciphertext_hash: CiphertextHash(vec![0xAA; 48]),
            proof_bytes: vec![0xBB; 128],
            schema_hash: SchemaHash(vec![0xCC; 32]),
            size_bucket: 4096,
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
            writer: Some(WriterSignature {
                key: vec![7; 10],
                signature: vec![8; 12],
            }),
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
    fn batch_entry_payload_counts_proof_and_writer() {
        let mut entry = SectorBatchAppendEntry {
            sector_id: SectorId::from_bytes(vec![1u8; 16]),
            entry: vec![0; 100],
            shape_proof: None,
            mode: ChannelMode::Encrypted,
            writer: None,
        };
        assert_eq!(entry.payload_bytes(), 100);
        entry.shape_proof = Some(sample_shape_proof());
        entry.writer = Some(WriterSignature {
            key: vec![0; 10],
            signature: vec![0; 20],
        });
        assert_eq!(entry.payload_bytes(), 100 + 128 + 30);
    }

    #[test]
    fn hash_newtypes_compare_by_value() {
        use std::collections::HashSet;

        assert_eq!(CiphertextHash(vec![1; 32]), CiphertextHash(vec![1; 32]));
        assert_ne!(CiphertextHash(vec![1; 32]), CiphertextHash(vec![2; 32]));
        assert_ne!(SchemaHash(vec![1; 32]), SchemaHash(vec![1; 31]));
        let set: HashSet<SchemaHash> = [SchemaHash(vec![3; 32]), SchemaHash(vec![3; 32])]
            .into_iter()
            .collect();
        assert_eq!(set.len(), 1);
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
            writer: Some(WriterSignature {
                key: vec![1],
                signature: vec![2],
            }),
        };
        let bytes = encode_canonical(&gossip).expect("encode");
        let decoded: GossipSectorAppend = decode_canonical(&bytes).expect("decode");
        assert_eq!(gossip, decoded);
        assert!(decoded.shape_proof.is_some());
    }

    #[test]
    fn read_log_response_writers_round_trip_and_default_empty() {
        let resp = SectorReadLogResponse {
            entries: vec![serde_bytes::ByteBuf::from(vec![1u8])],
            writers: vec![Some(WriterSignature {
                key: vec![1],
                signature: vec![2],
            })],
            error_code: None,
        };
        let bytes = encode_canonical(&resp).expect("encode");
        assert_eq!(
            decode_canonical::<SectorReadLogResponse>(&bytes).expect("decode"),
            resp
        );
        let bare = SectorReadLogResponse {
            writers: Vec::new(),
            ..resp
        };
        let bytes = encode_canonical(&bare).expect("encode");
        assert_eq!(
            decode_canonical::<SectorReadLogResponse>(&bytes).expect("decode"),
            bare
        );
    }
}
