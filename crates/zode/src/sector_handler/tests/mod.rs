//! Sector handler tests. Shared helpers live here; each module covers one
//! concern.

mod kv;
mod modes;
mod owner;
mod quota;
mod write_auth;

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use grid_core::{
    CborType, ChannelMode, ErrorCode, FieldDef, FieldSchema, GossipSectorAppend, KvContainsRequest,
    KvDeleteRequest, KvGetRequest, KvPrefixScanRequest, KvPutRequest, ProgramId,
    SectorAppendRequest, SectorBatchAppendEntry, SectorBatchAppendRequest, SectorId,
    SectorReadLogRequest, SectorReadLogResponse, SectorRequest, SectorResponse, ShapeProof,
    WriterSignature,
};
use grid_proof::ProofVerifierRegistry;
use grid_rpc::SectorDispatch;
use grid_storage::{RocksStorage, SectorStore, StorageConfig};
use tempfile::TempDir;
use zid::{IdentityId, IdentitySigningKey};

use super::{RequestOrigin, RpcSectorDispatch, SectorRequestHandler};
use crate::config::{AllowedModes, ProgramRules, SectorFilter, SectorLimitsConfig, WritePolicy};
use crate::metrics::ZodeMetrics;
use crate::types::{GossipAppendResult, GossipRejectReason};

type Handler = SectorRequestHandler<RocksStorage>;

fn pid() -> ProgramId {
    ProgramId::from([0x11; 32])
}

fn other_pid() -> ProgramId {
    ProgramId::from([0x22; 32])
}

fn sid(byte: u8) -> SectorId {
    SectorId::from_bytes(vec![byte; 32])
}

fn open_storage() -> (Arc<RocksStorage>, TempDir) {
    let dir = TempDir::new().expect("tempdir");
    let storage = RocksStorage::open(StorageConfig::new(dir.path())).expect("open");
    (Arc::new(storage), dir)
}

/// A handler subscribed to [`pid`], [`other_pid`] and every program in
/// `rules`. Programs without rules get the default (authenticated writers,
/// both modes, no schema, no proof).
fn handler_with(
    storage: &Arc<RocksStorage>,
    max_per_program_bytes: Option<u64>,
    rules: HashMap<ProgramId, ProgramRules>,
) -> Handler {
    handler_with_registry(
        storage,
        max_per_program_bytes,
        rules,
        ProofVerifierRegistry::new(),
    )
}

/// Like [`handler_with`], verifying proofs with `registry`.
fn handler_with_registry(
    storage: &Arc<RocksStorage>,
    max_per_program_bytes: Option<u64>,
    rules: HashMap<ProgramId, ProgramRules>,
    registry: ProofVerifierRegistry,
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
        Arc::new(registry),
        rules,
    )
}

fn handler(storage: &Arc<RocksStorage>, max_per_program_bytes: Option<u64>) -> Handler {
    handler_with(storage, max_per_program_bytes, HashMap::new())
}

/// Deterministic ML-DSA-87 identity key number `seed`.
fn key(seed: u8) -> IdentitySigningKey {
    zid::testkit::derive_identity_signing_key_from_seed(&[seed; 32], IdentityId::new([seed; 16]))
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

/// Bytes a stored writer adds to a program's usage.
fn writer_len() -> u64 {
    let w = sign(&key(1), &pid(), &sid(1), ChannelMode::Encrypted, b"x");
    grid_core::encode_canonical(&w).expect("encode").len() as u64
}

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

    fn request(&self) -> SectorAppendRequest {
        SectorAppendRequest {
            program_id: self.program_id,
            sector_id: self.sector_id.clone(),
            entry: self.entry.clone(),
            shape_proof: self.shape_proof.clone(),
            mode: self.mode,
            writer: self.writer.clone(),
        }
    }

    fn batch_entry(&self) -> SectorBatchAppendEntry {
        SectorBatchAppendEntry {
            sector_id: self.sector_id.clone(),
            entry: self.entry.clone(),
            shape_proof: self.shape_proof.clone(),
            mode: self.mode,
            writer: self.writer.clone(),
        }
    }

    fn gossip(&self, index: u64) -> GossipSectorAppend {
        GossipSectorAppend {
            program_id: self.program_id,
            sector_id: self.sector_id.clone(),
            index,
            payload: self.entry.clone(),
            shape_proof: self.shape_proof.clone(),
            mode: self.mode,
            writer: self.writer.clone(),
        }
    }
}

fn submit_single(h: &Handler, append: &Append, origin: RequestOrigin) -> Option<ErrorCode> {
    match h.handle_sector_request(&SectorRequest::Append(append.request()), origin) {
        SectorResponse::Append(r) => r.error_code,
        other => panic!("unexpected response {other:?}"),
    }
}

fn submit_batch(h: &Handler, appends: &[Append], origin: RequestOrigin) -> Vec<Option<ErrorCode>> {
    let req = SectorRequest::BatchAppend(SectorBatchAppendRequest {
        program_id: appends[0].program_id,
        entries: appends.iter().map(Append::batch_entry).collect(),
    });
    match h.handle_sector_request(&req, origin) {
        SectorResponse::BatchAppend(r) => r.results.iter().map(|r| r.error_code).collect(),
        other => panic!("unexpected response {other:?}"),
    }
}

/// Gossip at the sector's current length, so entries never collide.
fn submit_gossip(h: &Handler, append: &Append) -> GossipAppendResult {
    let index = log_length(h, &append.program_id, &append.sector_id);
    h.handle_gossip_append(&append.gossip(index))
}

fn log_length(h: &Handler, program_id: &ProgramId, sector_id: &SectorId) -> u64 {
    h.storage.log_length(program_id, sector_id).expect("len")
}

fn read_log(h: &Handler, program_id: ProgramId, sector_id: &SectorId) -> SectorReadLogResponse {
    let req = SectorRequest::ReadLog(SectorReadLogRequest {
        program_id,
        sector_id: sector_id.clone(),
        from_index: 0,
        max_entries: 64,
    });
    match h.handle_sector_request(&req, RequestOrigin::Remote) {
        SectorResponse::ReadLog(r) => r,
        other => panic!("unexpected response {other:?}"),
    }
}

/// Run `append` remotely through the single, batch and gossip paths and
/// check each is refused with `code` / a reason matching `reason`, storing
/// nothing.
fn assert_rejected_everywhere(
    h: &Handler,
    append: &Append,
    code: ErrorCode,
    reason: fn(&GossipRejectReason) -> bool,
    label: &str,
) {
    let before = log_length(h, &append.program_id, &append.sector_id);
    assert_eq!(
        submit_single(h, append, RequestOrigin::Remote),
        Some(code),
        "{label}: single"
    );
    assert_eq!(
        submit_batch(h, std::slice::from_ref(append), RequestOrigin::Remote),
        vec![Some(code)],
        "{label}: batch"
    );
    match submit_gossip(h, append) {
        GossipAppendResult::Rejected(r) => assert!(reason(&r), "{label}: gossip reason {r:?}"),
        other => panic!("{label}: gossip {other:?}"),
    }
    assert_eq!(
        log_length(h, &append.program_id, &append.sector_id),
        before,
        "{label}: nothing stored"
    );
}

/// Run `append` remotely through all three paths; each must store it.
fn assert_stored_everywhere(h: &Handler, append: &Append, label: &str) {
    let before = log_length(h, &append.program_id, &append.sector_id);
    assert_eq!(
        submit_single(h, append, RequestOrigin::Remote),
        None,
        "{label}: single"
    );
    assert_eq!(
        submit_batch(h, std::slice::from_ref(append), RequestOrigin::Remote),
        vec![None],
        "{label}: batch"
    );
    assert!(
        matches!(submit_gossip(h, append), GossipAppendResult::Stored),
        "{label}: gossip"
    );
    assert_eq!(
        log_length(h, &append.program_id, &append.sector_id),
        before + 3
    );
}

/// A program with explicit rules and a small schema for public entries.
fn chat_pid() -> ProgramId {
    ProgramId::from([0x33; 32])
}

fn note_schema() -> FieldSchema {
    FieldSchema {
        program_name: "note".into(),
        version: 1,
        fields: vec![FieldDef {
            key: "body".into(),
            value_type: CborType::TextString,
            optional: false,
        }],
    }
}

fn chat_rules(modes: AllowedModes) -> ProgramRules {
    ProgramRules {
        write_policy: WritePolicy::Authenticated,
        allowed_modes: modes,
        schemas: vec![note_schema()],
        proof_system: None,
        layout: None,
    }
}

fn chat_handler(storage: &Arc<RocksStorage>, modes: AllowedModes) -> Handler {
    handler_with(
        storage,
        None,
        HashMap::from([(chat_pid(), chat_rules(modes))]),
    )
}

#[derive(serde::Serialize)]
struct Note<'a> {
    body: &'a str,
}

/// A public entry matching [`note_schema`].
fn note(body: &str) -> Vec<u8> {
    grid_core::encode_canonical(&Note { body }).expect("encode")
}

/// A valid entry for `mode`: a note for public, opaque bytes for encrypted.
fn valid_entry(mode: ChannelMode) -> Vec<u8> {
    match mode {
        ChannelMode::Public => note("hello"),
        ChannelMode::Encrypted => b"opaque ciphertext".to_vec(),
    }
}

const MODES: [ChannelMode; 2] = [ChannelMode::Encrypted, ChannelMode::Public];
