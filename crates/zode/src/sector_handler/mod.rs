//! Sector protocol request handling: policy, limits, quotas and proof
//! checks in front of [`SectorStore`].
//!
//! Every request carries a [`RequestOrigin`]. Network peers and RPC
//! clients are [`RequestOrigin::Remote`]; services running inside this
//! process are [`RequestOrigin::Local`]. Only local callers may use the
//! service KV store (see [`kv`]).
//!
//! Appends: every remote or gossiped append carries an ML-DSA-87 writer
//! signature, and the program's [`ProgramRules`] decide the allowed channel
//! modes, who may write, and whether entries need a shape proof (encrypted)
//! or must match a field schema (public). See [`policy`].

mod append;
mod gossip;
mod kv;
mod policy;
mod quota;
#[cfg(test)]
mod tests;

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use grid_core::{
    ErrorCode, ProgramId, SectorAppendResult, SectorBatchAppendEntry, SectorBatchLogLengthRequest,
    SectorBatchLogLengthResponse, SectorId, SectorLogLengthRequest, SectorLogLengthResponse,
    SectorLogLengthResult, SectorReadLogRequest, SectorReadLogResponse, SectorRequest,
    SectorResponse, WriterSignature, MAX_BATCH_ENTRIES, MAX_BATCH_PAYLOAD_BYTES,
};
use grid_proof::ProofVerifierRegistry;
use grid_storage::{SectorStore, StorageError};
use tracing::warn;

use crate::config::{ProgramRules, SectorFilter, SectorLimitsConfig};
use crate::metrics::ZodeMetrics;
use crate::types::GossipRejectReason;
use quota::ProgramQuota;

/// Who sent a sector request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestOrigin {
    /// A service running inside this Zode process.
    Local,
    /// A network peer or an RPC client.
    Remote,
}

/// Handles incoming sector protocol requests, enforcing policy and limits
/// before delegating to `SectorStore`.
pub struct SectorRequestHandler<S> {
    storage: Arc<S>,
    topics: HashSet<ProgramId>,
    limits: SectorLimitsConfig,
    sector_filter: SectorFilter,
    metrics: Arc<ZodeMetrics>,
    proof_registry: Arc<ProofVerifierRegistry>,
    program_rules: HashMap<ProgramId, ProgramRules>,
    quota: ProgramQuota,
}

/// In-process services dispatch through the handler directly, so they are
/// [`RequestOrigin::Local`].
impl<S: SectorStore + Send + Sync + 'static> grid_rpc::SectorDispatch for SectorRequestHandler<S> {
    fn dispatch(&self, req: &SectorRequest) -> SectorResponse {
        self.handle_sector_request(req, RequestOrigin::Local)
    }
}

/// The dispatcher handed to the RPC server: every request is
/// [`RequestOrigin::Remote`].
pub(crate) struct RpcSectorDispatch<S>(pub(crate) Arc<SectorRequestHandler<S>>);

impl<S: SectorStore + Send + Sync + 'static> grid_rpc::SectorDispatch for RpcSectorDispatch<S> {
    fn dispatch(&self, req: &SectorRequest) -> SectorResponse {
        self.0.handle_sector_request(req, RequestOrigin::Remote)
    }
}

impl<S: SectorStore> SectorRequestHandler<S> {
    pub(crate) fn new(
        storage: Arc<S>,
        topics: HashSet<ProgramId>,
        limits: SectorLimitsConfig,
        sector_filter: SectorFilter,
        metrics: Arc<ZodeMetrics>,
        proof_registry: Arc<ProofVerifierRegistry>,
        program_rules: HashMap<ProgramId, ProgramRules>,
    ) -> Self {
        let quota = ProgramQuota::new(limits.max_per_program_bytes);
        Self {
            storage,
            topics,
            limits,
            sector_filter,
            metrics,
            proof_registry,
            program_rules,
            quota,
        }
    }

    /// The write policy of `program_id` (the default rules when it has
    /// none).
    pub(crate) fn write_policy(&self, program_id: &ProgramId) -> crate::config::WritePolicy {
        self.program_rules
            .get(program_id)
            .map_or(ProgramRules::default().write_policy, |r| r.write_policy)
    }

    /// Dispatch a sector request to the appropriate handler.
    pub(crate) fn handle_sector_request(
        &self,
        req: &SectorRequest,
        origin: RequestOrigin,
    ) -> SectorResponse {
        match req {
            SectorRequest::Append(r) => SectorResponse::Append(self.handle_append(r, origin)),
            SectorRequest::ReadLog(r) => SectorResponse::ReadLog(self.handle_read_log(r)),
            SectorRequest::LogLength(r) => SectorResponse::LogLength(self.handle_log_length(r)),
            SectorRequest::BatchAppend(r) => {
                SectorResponse::BatchAppend(self.handle_batch_append(r, origin))
            }
            SectorRequest::BatchLogLength(r) => {
                SectorResponse::BatchLogLength(self.handle_batch_log_length(r))
            }
            SectorRequest::KvGet(r) => SectorResponse::KvGet(self.handle_kv_get(r, origin)),
            SectorRequest::KvPut(r) => SectorResponse::KvPut(self.handle_kv_put(r, origin)),
            SectorRequest::KvDelete(r) => {
                SectorResponse::KvDelete(self.handle_kv_delete(r, origin))
            }
            SectorRequest::KvContains(r) => {
                SectorResponse::KvContains(self.handle_kv_contains(r, origin))
            }
            SectorRequest::KvPrefixScan(r) => {
                SectorResponse::KvPrefixScan(self.handle_kv_prefix_scan(r, origin))
            }
        }
    }

    fn handle_read_log(&self, req: &SectorReadLogRequest) -> SectorReadLogResponse {
        let failed = |code| SectorReadLogResponse {
            entries: Vec::new(),
            writers: Vec::new(),
            error_code: Some(code),
        };
        if let Err(code) = self.check_access(&req.program_id, &req.sector_id) {
            return failed(code);
        }
        let max = (req.max_entries as usize).min(MAX_BATCH_ENTRIES);
        let indexed = match self.storage.read_log_indexed(
            &req.program_id,
            &req.sector_id,
            req.from_index,
            max,
        ) {
            Ok(indexed) => indexed,
            Err(e) => return failed(storage_err_to_code(&e)),
        };
        let writers: Vec<Option<WriterSignature>> = indexed
            .iter()
            .map(|(index, _)| self.load_writer(&req.program_id, &req.sector_id, *index))
            .collect();
        let any_writer = writers.iter().any(Option::is_some);
        SectorReadLogResponse {
            entries: indexed
                .into_iter()
                .map(|(_, entry)| serde_bytes::ByteBuf::from(entry))
                .collect(),
            writers: if any_writer { writers } else { Vec::new() },
            error_code: None,
        }
    }

    fn load_writer(
        &self,
        program_id: &ProgramId,
        sector_id: &SectorId,
        index: u64,
    ) -> Option<WriterSignature> {
        match self.storage.get_writer(program_id, sector_id, index) {
            Ok(Some(bytes)) => grid_core::decode_canonical(&bytes).ok(),
            Ok(None) => None,
            Err(e) => {
                warn!(error = %e, "failed to read writer signature");
                None
            }
        }
    }

    fn handle_log_length(&self, req: &SectorLogLengthRequest) -> SectorLogLengthResponse {
        if let Err(code) = self.check_access(&req.program_id, &req.sector_id) {
            return SectorLogLengthResponse {
                length: 0,
                error_code: Some(code),
            };
        }
        match self.storage.log_length(&req.program_id, &req.sector_id) {
            Ok(length) => SectorLogLengthResponse {
                length,
                error_code: None,
            },
            Err(e) => SectorLogLengthResponse {
                length: 0,
                error_code: Some(storage_err_to_code(&e)),
            },
        }
    }

    fn handle_batch_log_length(
        &self,
        req: &SectorBatchLogLengthRequest,
    ) -> SectorBatchLogLengthResponse {
        if let Err(code) = self.check_program(&req.program_id) {
            return SectorBatchLogLengthResponse {
                results: Vec::new(),
                error_code: Some(code),
            };
        }
        if req.sector_ids.len() > MAX_BATCH_ENTRIES {
            return SectorBatchLogLengthResponse {
                results: Vec::new(),
                error_code: Some(ErrorCode::BatchTooLarge),
            };
        }
        let results = req
            .sector_ids
            .iter()
            .map(|sid| self.batch_log_length_one(&req.program_id, sid))
            .collect();
        SectorBatchLogLengthResponse {
            results,
            error_code: None,
        }
    }

    /// One sector of a batch length query, under the same sector filter as
    /// `LogLength` and `ReadLog`.
    fn batch_log_length_one(
        &self,
        program_id: &ProgramId,
        sector_id: &SectorId,
    ) -> SectorLogLengthResult {
        if !self.sector_allowed(sector_id) {
            self.metrics.inc_policy_rejection();
            return SectorLogLengthResult {
                length: 0,
                error_code: Some(ErrorCode::PolicyReject),
            };
        }
        match self.storage.log_length(program_id, sector_id) {
            Ok(length) => SectorLogLengthResult {
                length,
                error_code: None,
            },
            Err(e) => SectorLogLengthResult {
                length: 0,
                error_code: Some(storage_err_to_code(&e)),
            },
        }
    }

    fn check_access(&self, program_id: &ProgramId, sector_id: &SectorId) -> Result<(), ErrorCode> {
        self.check_program(program_id)?;
        if !self.sector_allowed(sector_id) {
            self.metrics.inc_policy_rejection();
            return Err(ErrorCode::PolicyReject);
        }
        Ok(())
    }

    /// Like [`check_access`] but returns [`GossipRejectReason`] for gossip diagnostics.
    fn check_gossip_access(
        &self,
        program_id: &ProgramId,
        sector_id: &SectorId,
    ) -> Result<(), GossipRejectReason> {
        if !self.topics.contains(program_id) {
            self.metrics.inc_policy_rejection();
            return Err(GossipRejectReason::ProgramNotSubscribed);
        }
        if !self.sector_allowed(sector_id) {
            self.metrics.inc_policy_rejection();
            return Err(GossipRejectReason::SectorFiltered);
        }
        Ok(())
    }

    fn check_program(&self, program_id: &ProgramId) -> Result<(), ErrorCode> {
        if self.topics.contains(program_id) {
            Ok(())
        } else {
            self.metrics.inc_policy_rejection();
            Err(ErrorCode::PolicyReject)
        }
    }

    fn sector_allowed(&self, sector_id: &SectorId) -> bool {
        match &self.sector_filter {
            SectorFilter::All => true,
            SectorFilter::AllowList(set) => set.contains(sector_id),
        }
    }

    fn check_entry_size(&self, size: usize) -> Result<(), ErrorCode> {
        if size as u64 > self.limits.max_slot_size_bytes {
            self.metrics.inc_limit_rejection();
            Err(ErrorCode::InvalidPayload)
        } else {
            Ok(())
        }
    }

    fn check_batch_append_limits(
        &self,
        entries: &[SectorBatchAppendEntry],
    ) -> Result<(), ErrorCode> {
        if entries.len() > MAX_BATCH_ENTRIES {
            return Err(ErrorCode::BatchTooLarge);
        }
        let total: usize = entries
            .iter()
            .map(SectorBatchAppendEntry::payload_bytes)
            .sum();
        if total > MAX_BATCH_PAYLOAD_BYTES {
            return Err(ErrorCode::BatchTooLarge);
        }
        Ok(())
    }
}

fn reject_all(entries: &[SectorBatchAppendEntry], code: ErrorCode) -> Vec<SectorAppendResult> {
    entries
        .iter()
        .map(|_| SectorAppendResult {
            ok: false,
            index: None,
            error_code: Some(code),
        })
        .collect()
}

fn storage_err_to_code(e: &StorageError) -> ErrorCode {
    match e {
        StorageError::BatchTooLarge(_) => ErrorCode::BatchTooLarge,
        StorageError::Full { .. } => ErrorCode::StorageFull,
        _ => ErrorCode::InvalidPayload,
    }
}
