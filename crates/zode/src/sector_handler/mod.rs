//! Sector protocol request handling: policy, limits, quotas, writer
//! signatures and proof checks in front of [`SectorStore`].
//!
//! Every request carries a [`RequestOrigin`]. Network peers and RPC
//! clients are [`RequestOrigin::Remote`]; services running inside this
//! process are [`RequestOrigin::Local`]. Only local callers may use the
//! service KV store (see [`kv`]), and only local callers may append without
//! a writer signature (see [`policy`]).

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
    ErrorCode, ProgramId, SectorBatchLogLengthRequest, SectorBatchLogLengthResponse, SectorId,
    SectorLogLengthRequest, SectorLogLengthResponse, SectorLogLengthResult, SectorReadLogRequest,
    SectorReadLogResponse, SectorRequest, SectorResponse, WriterSignature, MAX_BATCH_ENTRIES,
};
use grid_proof::ProofVerifierRegistry;
use grid_storage::{SectorStore, StorageError};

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
    /// `program_rules` holds the write rules per program; programs without
    /// an entry get [`ProgramRules::default`].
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

    /// Read entries with the writer signature stored for each, so readers
    /// can verify who wrote them.
    fn handle_read_log(&self, req: &SectorReadLogRequest) -> SectorReadLogResponse {
        if let Err(code) = self.check_access(&req.program_id, &req.sector_id) {
            return read_log_error(code);
        }
        let max = (req.max_entries as usize).min(MAX_BATCH_ENTRIES);
        let indexed = match self.storage.read_log_indexed(
            &req.program_id,
            &req.sector_id,
            req.from_index,
            max,
        ) {
            Ok(indexed) => indexed,
            Err(e) => return read_log_error(storage_err_to_code(&e)),
        };
        let mut entries = Vec::with_capacity(indexed.len());
        let mut writers = Vec::with_capacity(indexed.len());
        for (index, entry) in indexed {
            writers.push(self.load_writer(&req.program_id, &req.sector_id, index));
            entries.push(serde_bytes::ByteBuf::from(entry));
        }
        if writers.iter().all(Option::is_none) {
            writers.clear();
        }
        SectorReadLogResponse {
            entries,
            writers,
            error_code: None,
        }
    }

    fn load_writer(
        &self,
        program_id: &ProgramId,
        sector_id: &SectorId,
        index: u64,
    ) -> Option<WriterSignature> {
        let bytes = self
            .storage
            .get_writer(program_id, sector_id, index)
            .ok()
            .flatten()?;
        grid_core::decode_canonical(&bytes).ok()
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
            .map(|sid| match self.storage.log_length(&req.program_id, sid) {
                Ok(length) => SectorLogLengthResult {
                    length,
                    error_code: None,
                },
                Err(e) => SectorLogLengthResult {
                    length: 0,
                    error_code: Some(storage_err_to_code(&e)),
                },
            })
            .collect();
        SectorBatchLogLengthResponse {
            results,
            error_code: None,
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
}

fn read_log_error(code: ErrorCode) -> SectorReadLogResponse {
    SectorReadLogResponse {
        entries: Vec::new(),
        writers: Vec::new(),
        error_code: Some(code),
    }
}

fn storage_err_to_code(e: &StorageError) -> ErrorCode {
    match e {
        StorageError::BatchTooLarge(_) => ErrorCode::BatchTooLarge,
        StorageError::Full { .. } => ErrorCode::StorageFull,
        _ => ErrorCode::InvalidPayload,
    }
}
