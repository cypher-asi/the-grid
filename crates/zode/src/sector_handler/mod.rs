//! Sector protocol request handling: policy, limits, quotas and proof
//! checks in front of [`SectorStore`].
//!
//! Every request carries a [`RequestOrigin`]. Network peers and RPC
//! clients are [`RequestOrigin::Remote`]; services running inside this
//! process are [`RequestOrigin::Local`]. Only local callers may use the
//! service KV store (see [`kv`]).

mod gossip;
mod kv;
mod quota;
#[cfg(test)]
mod tests;

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use grid_core::{
    Cid, ErrorCode, ProgramId, ProofSystem, SectorAppendRequest, SectorAppendResponse,
    SectorAppendResult, SectorBatchAppendEntry, SectorBatchAppendRequest,
    SectorBatchAppendResponse, SectorBatchLogLengthRequest, SectorBatchLogLengthResponse, SectorId,
    SectorLogLengthRequest, SectorLogLengthResponse, SectorLogLengthResult, SectorReadLogRequest,
    SectorReadLogResponse, SectorRequest, SectorResponse, ShapeProof, MAX_BATCH_ENTRIES,
    MAX_BATCH_PAYLOAD_BYTES,
};
use grid_proof::ProofVerifierRegistry;
use grid_storage::{SectorStore, StorageError};
use tracing::warn;

use crate::config::{SectorFilter, SectorLimitsConfig};
use crate::metrics::ZodeMetrics;
use crate::types::GossipRejectReason;
use quota::{ProgramQuota, QuotaError};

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
    program_proof_config: HashMap<ProgramId, ProofSystem>,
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
        program_proof_config: HashMap<ProgramId, ProofSystem>,
    ) -> Self {
        let quota = ProgramQuota::new(limits.max_per_program_bytes);
        Self {
            storage,
            topics,
            limits,
            sector_filter,
            metrics,
            proof_registry,
            program_proof_config,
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
            SectorRequest::Append(r) => SectorResponse::Append(self.handle_append(r)),
            SectorRequest::ReadLog(r) => SectorResponse::ReadLog(self.handle_read_log(r)),
            SectorRequest::LogLength(r) => SectorResponse::LogLength(self.handle_log_length(r)),
            SectorRequest::BatchAppend(r) => {
                SectorResponse::BatchAppend(self.handle_batch_append(r))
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

    fn handle_append(&self, req: &SectorAppendRequest) -> SectorAppendResponse {
        let result = self
            .check_access(&req.program_id, &req.sector_id)
            .and_then(|()| self.check_entry_size(req.entry.len()))
            .and_then(|()| self.verify_proof(&req.program_id, &req.entry, req.shape_proof.as_ref()))
            .and_then(|()| {
                self.append_with_quota(
                    &req.program_id,
                    &req.sector_id,
                    &req.entry,
                    req.shape_proof.as_ref(),
                )
            });
        match result {
            Ok(index) => SectorAppendResponse {
                ok: true,
                index: Some(index),
                error_code: None,
            },
            Err(code) => SectorAppendResponse {
                ok: false,
                index: None,
                error_code: Some(code),
            },
        }
    }

    /// Reserve quota, append, and store the proof. The reservation is
    /// released if the append fails.
    fn append_with_quota(
        &self,
        program_id: &ProgramId,
        sector_id: &SectorId,
        entry: &[u8],
        proof: Option<&ShapeProof>,
    ) -> Result<u64, ErrorCode> {
        let bytes = entry.len() as u64;
        self.reserve_quota(program_id, bytes)?;
        match self.storage.append(program_id, sector_id, entry) {
            Ok(index) => {
                self.metrics.inc_sectors_stored();
                if let Some(proof) = proof {
                    self.store_proof(program_id, sector_id, index, proof);
                }
                Ok(index)
            }
            Err(e) => {
                self.quota.release(program_id, bytes);
                Err(storage_err_to_code(&e))
            }
        }
    }

    fn reserve_quota(&self, program_id: &ProgramId, bytes: u64) -> Result<(), ErrorCode> {
        match self.quota.reserve(&*self.storage, program_id, bytes) {
            Ok(()) => Ok(()),
            Err(QuotaError::Exceeded { used, max }) => {
                self.metrics.inc_limit_rejection();
                tracing::debug!(%program_id, used, max, "program storage quota exceeded");
                Err(ErrorCode::StorageFull)
            }
            Err(QuotaError::Storage(e)) => {
                warn!(error = %e, "quota usage lookup failed");
                Err(storage_err_to_code(&e))
            }
        }
    }

    fn store_proof(
        &self,
        program_id: &ProgramId,
        sector_id: &SectorId,
        index: u64,
        proof: &ShapeProof,
    ) {
        let mut buf = Vec::new();
        if ciborium::into_writer(proof, &mut buf).is_ok() {
            if let Err(e) = self.storage.store_proof(program_id, sector_id, index, &buf) {
                warn!(error = %e, "failed to store shape proof");
            }
        }
    }

    fn handle_read_log(&self, req: &SectorReadLogRequest) -> SectorReadLogResponse {
        if let Err(code) = self.check_access(&req.program_id, &req.sector_id) {
            return SectorReadLogResponse {
                entries: Vec::new(),
                error_code: Some(code),
                writers: Vec::new(),
            };
        }
        let max = (req.max_entries as usize).min(MAX_BATCH_ENTRIES);
        match self
            .storage
            .read_log(&req.program_id, &req.sector_id, req.from_index, max)
        {
            Ok(entries) => SectorReadLogResponse {
                entries: entries
                    .into_iter()
                    .map(serde_bytes::ByteBuf::from)
                    .collect(),
                error_code: None,
                writers: Vec::new(),
            },
            Err(e) => SectorReadLogResponse {
                entries: Vec::new(),
                error_code: Some(storage_err_to_code(&e)),
                writers: Vec::new(),
            },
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

    fn handle_batch_append(&self, req: &SectorBatchAppendRequest) -> SectorBatchAppendResponse {
        if let Err(code) = self
            .check_program(&req.program_id)
            .and_then(|()| self.check_batch_append_limits(&req.entries))
        {
            return SectorBatchAppendResponse {
                results: reject_all(&req.entries, code),
            };
        }
        let results = req
            .entries
            .iter()
            .map(|e| self.append_one(&req.program_id, e))
            .collect();
        SectorBatchAppendResponse { results }
    }

    fn append_one(&self, pid: &ProgramId, entry: &SectorBatchAppendEntry) -> SectorAppendResult {
        let result = if self.sector_allowed(&entry.sector_id) {
            self.verify_proof(pid, &entry.entry, entry.shape_proof.as_ref())
                .and_then(|()| {
                    self.append_with_quota(
                        pid,
                        &entry.sector_id,
                        &entry.entry,
                        entry.shape_proof.as_ref(),
                    )
                })
        } else {
            Err(ErrorCode::PolicyReject)
        };
        match result {
            Ok(index) => SectorAppendResult {
                ok: true,
                index: Some(index),
                error_code: None,
            },
            Err(code) => SectorAppendResult {
                ok: false,
                index: None,
                error_code: Some(code),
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

    /// Verify the shape proof for a sector append, if required.
    fn verify_proof(
        &self,
        program_id: &ProgramId,
        entry: &[u8],
        proof: Option<&ShapeProof>,
    ) -> Result<(), ErrorCode> {
        self.verify_proof_detailed(program_id, entry, proof)
            .map_err(|_| ErrorCode::ProofInvalid)
    }

    /// Like [`verify_proof`] but returns a specific [`GossipRejectReason`]
    /// for diagnostics.
    fn verify_proof_detailed(
        &self,
        program_id: &ProgramId,
        entry: &[u8],
        proof: Option<&ShapeProof>,
    ) -> Result<(), GossipRejectReason> {
        let proof_system = match self.program_proof_config.get(program_id) {
            Some(ps) => ps,
            None => return Ok(()),
        };
        if *proof_system == ProofSystem::None {
            return Ok(());
        }

        let shape_proof = proof.ok_or(GossipRejectReason::ProofMissing)?;

        let actual_ct_hash = grid_crypto::poseidon_ciphertext_hash(entry)
            .map_err(|_| GossipRejectReason::CiphertextMalformed)?;

        if actual_ct_hash.as_slice() != &*shape_proof.ciphertext_hash {
            return Err(GossipRejectReason::CiphertextHashMismatch);
        }

        let mut payload_ctx = Vec::with_capacity(68);
        payload_ctx.extend_from_slice(&shape_proof.ciphertext_hash);
        payload_ctx.extend_from_slice(&shape_proof.schema_hash);
        payload_ctx.extend_from_slice(&shape_proof.size_bucket.to_le_bytes());

        let cid = Cid::from_ciphertext(entry);
        self.proof_registry
            .verify(
                &shape_proof.proof_system,
                &cid,
                program_id,
                0,
                &shape_proof.proof_bytes,
                Some(&payload_ctx),
            )
            .map_err(|e| GossipRejectReason::ProofVerificationFailed {
                detail: e.to_string(),
            })?;

        Ok(())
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
        let total: usize = entries.iter().map(|e| e.entry.len()).sum();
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
