//! Sector handler tests. Shared fixtures live here: storage, handlers with
//! program rules, deterministic writer keys, and helpers that submit one
//! append through each path (single append, batch append, gossip) and
//! normalize the result so one table can cover every path.

mod default_rules;
mod kv;
mod modes;
mod owner;
mod quota;
mod write_auth;

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use grid_core::{
    CborType, ChannelMode, ErrorCode, FieldDef, FieldSchema, GossipSectorAppend, ProgramId,
    SectorAppendRequest, SectorBatchAppendEntry, SectorBatchAppendRequest, SectorId,
    SectorReadLogRequest, SectorReadLogResponse, SectorRequest, SectorResponse, ShapeProof,
    WriterSignature,
};
use grid_proof::ProofVerifierRegistry;
use grid_storage::{RocksStorage, SectorStore, StorageConfig};
use serde::Serialize;
use tempfile::TempDir;
use zid::{IdentityId, IdentitySigningKey};

use super::{RequestOrigin, SectorRequestHandler};
use crate::config::{AllowedModes, ProgramRules, SectorFilter, SectorLimitsConfig, WritePolicy};
use crate::metrics::ZodeMetrics;
use crate::types::{GossipAppendResult, GossipRejectReason};

type Handler = SectorRequestHandler<RocksStorage>;

/// A program without explicit rules (authenticated writers, both modes).
fn pid() -> ProgramId {
    ProgramId::from([0x11; 32])
}

/// A second subscribed program without explicit rules.
fn other_pid() -> ProgramId {
    ProgramId::from([0x22; 32])
}

fn sid(byte: u8) -> SectorId {
    SectorId::from_bytes(vec![byte; 32])
}

const MODES: [ChannelMode; 2] = [ChannelMode::Encrypted, ChannelMode::Public];

fn other_mode(mode: ChannelMode) -> ChannelMode {
    match mode {
        ChannelMode::Encrypted => ChannelMode::Public,
        ChannelMode::Public => ChannelMode::Encrypted,
    }
}

fn open_storage() -> (Arc<RocksStorage>, TempDir) {
    let dir = TempDir::new().expect("tempdir");
    let storage = RocksStorage::open(StorageConfig::new(dir.path())).expect("open");
    (Arc::new(storage), dir)
}

/// A handler subscribed to [`pid`], [`other_pid`] and every program in
/// `rules`.
fn handler_with(
    storage: &Arc<RocksStorage>,
    max_per_program_bytes: Option<u64>,
    rules: HashMap<ProgramId, ProgramRules>,
) -> Handler {
    let limits = SectorLimitsConfig {
        max_per_program_bytes,
        ..SectorLimitsConfig::default()
    };
    let mut topics = HashSet::from([pid(), other_pid()]);
    topics.extend(rules.keys().copied());
    SectorRequestHandler::new(
        Arc::clone(storage),
        topics,
        limits,
        SectorFilter::All,
        Arc::new(ZodeMetrics::default()),
        Arc::new(ProofVerifierRegistry::new()),
        rules,
    )
}

fn handler(storage: &Arc<RocksStorage>, max_per_program_bytes: Option<u64>) -> Handler {
    handler_with(storage, max_per_program_bytes, HashMap::new())
}

/// A handler with no quota and one program with explicit rules.
fn rules_handler(
    storage: &Arc<RocksStorage>,
    program_id: ProgramId,
    rules: ProgramRules,
) -> Handler {
    handler_with(storage, None, HashMap::from([(program_id, rules)]))
}

// ---------------------------------------------------------------------------
// Writers
// ---------------------------------------------------------------------------

/// Deterministic ML-DSA-87 identity key number `seed`.
fn key(seed: u8) -> IdentitySigningKey {
    zid::testkit::derive_identity_signing_key_from_seed([seed; 32], IdentityId::new([seed; 16]))
        .expect("identity key")
}

fn sign(
    key: &IdentitySigningKey,
    program_id: &ProgramId,
    sector_id: &SectorId,
    mode: ChannelMode,
    entry: &[u8],
) -> WriterSignature {
    grid_crypto::sign_append(key, program_id, sector_id, mode, entry).expect("sign append")
}

// ---------------------------------------------------------------------------
// Test program: authenticated writers, a small schema for public entries
// ---------------------------------------------------------------------------

/// A program with explicit rules: see [`chat_rules`].
fn chat_pid() -> ProgramId {
    ProgramId::from([0x33; 32])
}

fn note_schema() -> FieldSchema {
    FieldSchema {
        program_name: "note".into(),
        version: 1,
        fields: vec![
            FieldDef {
                key: "body".into(),
                value_type: CborType::TextString,
                optional: false,
            },
            FieldDef {
                key: "n".into(),
                value_type: CborType::UnsignedInt,
                optional: true,
            },
        ],
    }
}

/// Authenticated writers, `modes`, [`note_schema`] for public entries and
/// no shape proof, so no Groth16 keys are needed.
fn chat_rules(modes: AllowedModes) -> ProgramRules {
    ProgramRules {
        write_policy: WritePolicy::Authenticated,
        allowed_modes: modes,
        schemas: vec![note_schema()],
        proof_system: None,
    }
}

#[derive(Serialize)]
struct Note<'a> {
    body: &'a str,
}

/// A public entry that matches [`note_schema`].
fn note(body: &str) -> Vec<u8> {
    grid_core::encode_canonical(&Note { body }).expect("encode note")
}

/// An entry that is valid in `mode` for [`chat_rules`].
fn valid_entry(mode: ChannelMode) -> Vec<u8> {
    match mode {
        ChannelMode::Encrypted => b"opaque ciphertext bytes".to_vec(),
        ChannelMode::Public => note("hello"),
    }
}

/// A syntactically complete shape proof (it would not verify).
fn dummy_shape_proof() -> ShapeProof {
    ShapeProof {
        proof_system: grid_core::ProofSystem::Groth16,
        ciphertext_hash: vec![0u8; 32].into(),
        proof_bytes: vec![0u8; 128],
        schema_hash: note_schema().schema_hash().to_vec().into(),
        size_bucket: 1024,
    }
}

// ---------------------------------------------------------------------------
// Appends through each path
// ---------------------------------------------------------------------------

/// One append, before it is put on a path.
#[derive(Clone)]
struct Append {
    program_id: ProgramId,
    sector_id: SectorId,
    mode: ChannelMode,
    entry: Vec<u8>,
    shape_proof: Option<ShapeProof>,
    writer: Option<WriterSignature>,
}

impl Append {
    fn unsigned(
        program_id: ProgramId,
        sector_id: SectorId,
        mode: ChannelMode,
        entry: &[u8],
    ) -> Self {
        Self {
            program_id,
            sector_id,
            mode,
            entry: entry.to_vec(),
            shape_proof: None,
            writer: None,
        }
    }

    /// Signed by `key` over exactly these inputs.
    fn signed(
        key: &IdentitySigningKey,
        program_id: ProgramId,
        sector_id: SectorId,
        mode: ChannelMode,
        entry: &[u8],
    ) -> Self {
        let writer = sign(key, &program_id, &sector_id, mode, entry);
        Self {
            writer: Some(writer),
            ..Self::unsigned(program_id, sector_id, mode, entry)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Path {
    Single,
    Batch,
    Gossip,
}

const DIRECT_PATHS: [Path; 2] = [Path::Single, Path::Batch];
const ALL_PATHS: [Path; 3] = [Path::Single, Path::Batch, Path::Gossip];

/// The gossip reject reason without its details.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reason {
    ProgramNotSubscribed,
    SectorFiltered,
    EntryTooLarge,
    ProofMissing,
    CiphertextMalformed,
    CiphertextHashMismatch,
    ProofVerificationFailed,
    WriterMissing,
    WriterSignatureInvalid,
    WriterNotAllowed,
    ModeNotAllowed,
    ProofNotAllowed,
    SchemaViolation,
    QuotaExceeded,
    StorageError,
}

impl From<&GossipRejectReason> for Reason {
    fn from(reason: &GossipRejectReason) -> Self {
        use GossipRejectReason as R;
        match reason {
            R::ProgramNotSubscribed => Self::ProgramNotSubscribed,
            R::SectorFiltered => Self::SectorFiltered,
            R::EntryTooLarge { .. } => Self::EntryTooLarge,
            R::ProofMissing => Self::ProofMissing,
            R::CiphertextMalformed => Self::CiphertextMalformed,
            R::CiphertextHashMismatch => Self::CiphertextHashMismatch,
            R::ProofVerificationFailed { .. } => Self::ProofVerificationFailed,
            R::WriterMissing => Self::WriterMissing,
            R::WriterSignatureInvalid => Self::WriterSignatureInvalid,
            R::WriterNotAllowed => Self::WriterNotAllowed,
            R::ModeNotAllowed => Self::ModeNotAllowed,
            R::ProofNotAllowed => Self::ProofNotAllowed,
            R::SchemaViolation { .. } => Self::SchemaViolation,
            R::QuotaExceeded { .. } => Self::QuotaExceeded,
            R::StorageError { .. } => Self::StorageError,
        }
    }
}

/// What one path reported for one append.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Stored,
    Duplicate,
    /// A direct append's error code.
    Code(ErrorCode),
    /// A gossip append's reject reason.
    Rejected(Reason),
}

/// A rejection as both paths report it.
#[derive(Debug, Clone, Copy)]
struct Rejection {
    code: ErrorCode,
    reason: Reason,
}

impl Rejection {
    const fn new(code: ErrorCode, reason: Reason) -> Self {
        Self { code, reason }
    }

    fn on(self, path: Path) -> Outcome {
        match path {
            Path::Single | Path::Batch => Outcome::Code(self.code),
            Path::Gossip => Outcome::Rejected(self.reason),
        }
    }
}

const WRITER_MISSING: Rejection =
    Rejection::new(ErrorCode::WriterUnauthorized, Reason::WriterMissing);
const WRITER_INVALID: Rejection = Rejection::new(
    ErrorCode::WriterUnauthorized,
    Reason::WriterSignatureInvalid,
);
const WRITER_NOT_ALLOWED: Rejection =
    Rejection::new(ErrorCode::WriterUnauthorized, Reason::WriterNotAllowed);
const MODE_NOT_ALLOWED: Rejection = Rejection::new(ErrorCode::PolicyReject, Reason::ModeNotAllowed);
const PROOF_NOT_ALLOWED: Rejection =
    Rejection::new(ErrorCode::InvalidPayload, Reason::ProofNotAllowed);
const SCHEMA_VIOLATION: Rejection =
    Rejection::new(ErrorCode::InvalidPayload, Reason::SchemaViolation);
const PROOF_MISSING: Rejection = Rejection::new(ErrorCode::ProofInvalid, Reason::ProofMissing);

/// Submit `append` on `path`. Gossip is always remote and uses the
/// sector's current length as its index, so it never collides.
fn submit(h: &Handler, append: &Append, origin: RequestOrigin, path: Path) -> Outcome {
    match path {
        Path::Single => code_outcome(submit_single(h, append, origin)),
        Path::Batch => code_outcome(submit_batch(h, append, origin)),
        Path::Gossip => {
            let index = log_length(h, &append.program_id, &append.sector_id);
            match h.handle_gossip_append(&gossip_msg(append, index)) {
                GossipAppendResult::Stored => Outcome::Stored,
                GossipAppendResult::Duplicate => Outcome::Duplicate,
                GossipAppendResult::Rejected(reason) => Outcome::Rejected(Reason::from(&reason)),
            }
        }
    }
}

fn code_outcome(code: Option<ErrorCode>) -> Outcome {
    code.map_or(Outcome::Stored, Outcome::Code)
}

fn submit_single(h: &Handler, append: &Append, origin: RequestOrigin) -> Option<ErrorCode> {
    let req = SectorRequest::Append(SectorAppendRequest {
        program_id: append.program_id,
        sector_id: append.sector_id.clone(),
        entry: append.entry.clone(),
        shape_proof: append.shape_proof.clone(),
        mode: append.mode,
        writer: append.writer.clone(),
    });
    match h.handle_sector_request(&req, origin) {
        SectorResponse::Append(r) => {
            assert_eq!(r.ok, r.error_code.is_none(), "ok flag disagrees");
            r.error_code
        }
        other => panic!("unexpected response {other:?}"),
    }
}

fn batch_entry(append: &Append) -> SectorBatchAppendEntry {
    SectorBatchAppendEntry {
        sector_id: append.sector_id.clone(),
        entry: append.entry.clone(),
        shape_proof: append.shape_proof.clone(),
        mode: append.mode,
        writer: append.writer.clone(),
    }
}

/// Submit a one-entry batch and return that entry's error code.
fn submit_batch(h: &Handler, append: &Append, origin: RequestOrigin) -> Option<ErrorCode> {
    let codes = submit_batch_entries(h, append.program_id, vec![batch_entry(append)], origin);
    assert_eq!(codes.len(), 1, "one result per entry");
    codes[0]
}

fn submit_batch_entries(
    h: &Handler,
    program_id: ProgramId,
    entries: Vec<SectorBatchAppendEntry>,
    origin: RequestOrigin,
) -> Vec<Option<ErrorCode>> {
    let req = SectorRequest::BatchAppend(SectorBatchAppendRequest {
        program_id,
        entries,
    });
    match h.handle_sector_request(&req, origin) {
        SectorResponse::BatchAppend(resp) => resp.results.iter().map(|r| r.error_code).collect(),
        other => panic!("unexpected response {other:?}"),
    }
}

fn gossip_msg(append: &Append, index: u64) -> GossipSectorAppend {
    GossipSectorAppend {
        program_id: append.program_id,
        sector_id: append.sector_id.clone(),
        index,
        payload: append.entry.clone(),
        shape_proof: append.shape_proof.clone(),
        mode: append.mode,
        writer: append.writer.clone(),
    }
}

fn log_length(h: &Handler, program_id: &ProgramId, sector_id: &SectorId) -> u64 {
    h.storage
        .log_length(program_id, sector_id)
        .expect("log length")
}

fn read_log(h: &Handler, program_id: ProgramId, sector_id: &SectorId) -> SectorReadLogResponse {
    let req = SectorRequest::ReadLog(SectorReadLogRequest {
        program_id,
        sector_id: sector_id.clone(),
        from_index: 0,
        max_entries: 64,
    });
    match h.handle_sector_request(&req, RequestOrigin::Remote) {
        SectorResponse::ReadLog(r) => {
            assert_eq!(r.error_code, None, "read log failed");
            r
        }
        other => panic!("unexpected response {other:?}"),
    }
}

/// Submit `append` remotely on every path and assert each rejects it with
/// `expected` without storing anything.
fn assert_rejected_everywhere(h: &Handler, append: &Append, expected: Rejection, label: &str) {
    let before = log_length(h, &append.program_id, &append.sector_id);
    for path in ALL_PATHS {
        assert_eq!(
            submit(h, append, RequestOrigin::Remote, path),
            expected.on(path),
            "{label}: {path:?}, {} mode",
            append.mode
        );
    }
    assert_eq!(
        log_length(h, &append.program_id, &append.sector_id),
        before,
        "{label}: a rejected append was stored"
    );
}

/// Submit `append` remotely on every path and assert each stores it.
fn assert_stored_everywhere(h: &Handler, append: &Append, label: &str) {
    for path in ALL_PATHS {
        assert_eq!(
            submit(h, append, RequestOrigin::Remote, path),
            Outcome::Stored,
            "{label}: {path:?}, {} mode",
            append.mode
        );
    }
}
