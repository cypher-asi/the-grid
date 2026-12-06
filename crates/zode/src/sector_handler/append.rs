//! Direct appends (single and batch) and the storage step shared with
//! gossip: quota reservation, the entry, its proof and its writer.

use grid_core::{
    ErrorCode, ProgramId, SectorAppendRequest, SectorAppendResponse, SectorAppendResult,
    SectorBatchAppendEntry, SectorBatchAppendRequest, SectorBatchAppendResponse, SectorId,
    ShapeProof, WriterSignature, MAX_BATCH_ENTRIES, MAX_BATCH_PAYLOAD_BYTES,
};
use grid_storage::SectorStore;
use tracing::warn;

use super::policy::AppendCandidate;
use super::quota::QuotaError;
use super::{storage_err_to_code, RequestOrigin, SectorRequestHandler};
use crate::types::GossipRejectReason;

impl<S: SectorStore> SectorRequestHandler<S> {
    pub(super) fn handle_append(
        &self,
        req: &SectorAppendRequest,
        origin: RequestOrigin,
    ) -> SectorAppendResponse {
        let candidate = AppendCandidate::from_request(req);
        let result = self
            .check_access(&req.program_id, &req.sector_id)
            .and_then(|()| self.check_entry_size(req.entry.len()))
            .and_then(|()| {
                self.check_content(&candidate, origin)
                    .map_err(|reason| reason_to_code(&reason))
            })
            .and_then(|()| self.append_with_quota(&candidate));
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

    pub(super) fn handle_batch_append(
        &self,
        req: &SectorBatchAppendRequest,
        origin: RequestOrigin,
    ) -> SectorBatchAppendResponse {
        if let Err(code) = self
            .check_program(&req.program_id)
            .and_then(|()| check_batch_append_limits(&req.entries))
        {
            return SectorBatchAppendResponse {
                results: reject_all(&req.entries, code),
            };
        }
        let results = req
            .entries
            .iter()
            .map(|e| self.append_one(&req.program_id, e, origin))
            .collect();
        SectorBatchAppendResponse { results }
    }

    fn append_one(
        &self,
        pid: &ProgramId,
        entry: &SectorBatchAppendEntry,
        origin: RequestOrigin,
    ) -> SectorAppendResult {
        let candidate = AppendCandidate::from_batch_entry(pid, entry);
        let result = if self.sector_allowed(&entry.sector_id) {
            self.check_entry_size(entry.entry.len())
                .and_then(|()| {
                    self.check_content(&candidate, origin)
                        .map_err(|reason| reason_to_code(&reason))
                })
                .and_then(|()| self.append_with_quota(&candidate))
        } else {
            self.metrics.inc_policy_rejection();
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

    /// Reserve quota, append, then store the proof and the writer. The
    /// reservation is released if the append fails.
    fn append_with_quota(&self, candidate: &AppendCandidate<'_>) -> Result<u64, ErrorCode> {
        let writer = encode_writer(candidate.writer);
        let bytes = stored_bytes(candidate.entry, writer.as_deref());
        self.reserve_quota(candidate.program_id, bytes)
            .map_err(|reason| reason_to_code(&reason))?;
        match self
            .storage
            .append(candidate.program_id, candidate.sector_id, candidate.entry)
        {
            Ok(index) => {
                self.store_extras(candidate, index, writer.as_deref());
                Ok(index)
            }
            Err(e) => {
                self.quota.release(candidate.program_id, bytes);
                Err(storage_err_to_code(&e))
            }
        }
    }

    pub(super) fn reserve_quota(
        &self,
        program_id: &ProgramId,
        bytes: u64,
    ) -> Result<(), GossipRejectReason> {
        match self.quota.reserve(&*self.storage, program_id, bytes) {
            Ok(()) => Ok(()),
            Err(QuotaError::Exceeded { used, max }) => {
                self.metrics.inc_limit_rejection();
                tracing::debug!(%program_id, used, max, "program storage quota exceeded");
                Err(GossipRejectReason::QuotaExceeded { used, max })
            }
            Err(QuotaError::Storage(e)) => {
                warn!(error = %e, "quota usage lookup failed");
                Err(GossipRejectReason::StorageError {
                    detail: e.to_string(),
                })
            }
        }
    }

    /// After an entry is stored at `index`: count it and store its proof
    /// and its encoded writer signature next to it.
    pub(super) fn store_extras(
        &self,
        candidate: &AppendCandidate<'_>,
        index: u64,
        writer: Option<&[u8]>,
    ) {
        self.metrics.inc_sectors_stored();
        if let Some(proof) = candidate.shape_proof {
            self.store_proof(candidate.program_id, candidate.sector_id, index, proof);
        }
        if let Some(writer) = writer {
            if let Err(e) =
                self.storage
                    .store_writer(candidate.program_id, candidate.sector_id, index, writer)
            {
                warn!(error = %e, "failed to store writer signature");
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
}

/// Canonical CBOR of the writer signature, as stored. `None` when there is
/// no writer or it cannot be encoded (an in-memory struct of two byte
/// strings always encodes; the fallback only avoids a panic path).
pub(super) fn encode_writer(writer: Option<&WriterSignature>) -> Option<Vec<u8>> {
    writer.and_then(|w| grid_core::encode_canonical(w).ok())
}

/// Bytes an append adds to its program's quota: the entry and its stored
/// writer signature.
pub(super) fn stored_bytes(entry: &[u8], writer: Option<&[u8]>) -> u64 {
    (entry.len() + writer.map_or(0, <[u8]>::len)) as u64
}

/// The error code a direct append reports for a detailed rejection.
pub(super) fn reason_to_code(reason: &GossipRejectReason) -> ErrorCode {
    use GossipRejectReason as R;
    match reason {
        R::ProgramNotSubscribed | R::SectorFiltered | R::ModeNotAllowed => ErrorCode::PolicyReject,
        R::WriterMissing | R::WriterSignatureInvalid | R::WriterNotAllowed => {
            ErrorCode::WriterUnauthorized
        }
        R::ProofMissing
        | R::CiphertextMalformed
        | R::CiphertextHashMismatch
        | R::ProofVerificationFailed { .. } => ErrorCode::ProofInvalid,
        R::QuotaExceeded { .. } => ErrorCode::StorageFull,
        R::EntryTooLarge { .. }
        | R::ProofNotAllowed
        | R::SchemaViolation { .. }
        | R::StorageError { .. } => ErrorCode::InvalidPayload,
    }
}

fn check_batch_append_limits(entries: &[SectorBatchAppendEntry]) -> Result<(), ErrorCode> {
    if entries.len() > MAX_BATCH_ENTRIES {
        return Err(ErrorCode::BatchTooLarge);
    }
    let total: usize = entries.iter().map(|e| e.entry.len()).sum();
    if total > MAX_BATCH_PAYLOAD_BYTES {
        return Err(ErrorCode::BatchTooLarge);
    }
    Ok(())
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
