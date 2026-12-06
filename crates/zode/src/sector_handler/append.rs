//! Direct appends: single and batch.
//!
//! Each entry runs access, size and content checks (see [`super::policy`]),
//! then reserves quota for the entry plus its encoded writer, and stores the
//! entry, its shape proof metadata and its writer.

use grid_core::{
    ErrorCode, ProgramId, SectorAppendRequest, SectorAppendResponse, SectorAppendResult,
    SectorBatchAppendEntry, SectorBatchAppendRequest, SectorBatchAppendResponse, ShapeProof,
    WriterSignature,
};
use grid_storage::SectorStore;
use tracing::warn;

use super::policy::{reason_to_code, AppendCandidate};
use super::quota::QuotaError;
use super::{reject_all, storage_err_to_code, RequestOrigin, SectorRequestHandler};
use crate::types::GossipRejectReason;

/// Canonical CBOR of a writer, as stored; `None` without a writer.
pub(super) fn encode_writer(writer: Option<&WriterSignature>) -> Option<Vec<u8>> {
    writer.and_then(|w| grid_core::encode_canonical(w).ok())
}

/// Bytes an append adds to its program's usage: entry plus stored writer.
pub(super) fn stored_bytes(entry: &[u8], writer: Option<&[u8]>) -> u64 {
    (entry.len() + writer.map_or(0, <[u8]>::len)) as u64
}

impl<S: SectorStore> SectorRequestHandler<S> {
    pub(super) fn handle_append(
        &self,
        req: &SectorAppendRequest,
        origin: RequestOrigin,
    ) -> SectorAppendResponse {
        let result = self
            .check_access(&req.program_id, &req.sector_id)
            .and_then(|()| self.check_entry_size(req.entry.len()))
            .and_then(|()| self.append_checked(&AppendCandidate::from_request(req), origin));
        SectorAppendResponse {
            ok: result.is_ok(),
            index: result.ok(),
            error_code: result.err(),
        }
    }

    pub(super) fn handle_batch_append(
        &self,
        req: &SectorBatchAppendRequest,
        origin: RequestOrigin,
    ) -> SectorBatchAppendResponse {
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
            .map(|e| self.append_one(&req.program_id, e, origin))
            .collect();
        SectorBatchAppendResponse { results }
    }

    fn append_one(
        &self,
        program_id: &ProgramId,
        entry: &SectorBatchAppendEntry,
        origin: RequestOrigin,
    ) -> SectorAppendResult {
        let result = if self.sector_allowed(&entry.sector_id) {
            self.check_entry_size(entry.entry.len()).and_then(|()| {
                self.append_checked(&AppendCandidate::from_batch(program_id, entry), origin)
            })
        } else {
            self.metrics.inc_policy_rejection();
            Err(ErrorCode::PolicyReject)
        };
        SectorAppendResult {
            ok: result.is_ok(),
            index: result.ok(),
            error_code: result.err(),
        }
    }

    /// Content checks, quota, then storage.
    fn append_checked(
        &self,
        candidate: &AppendCandidate<'_>,
        origin: RequestOrigin,
    ) -> Result<u64, ErrorCode> {
        self.check_content(candidate, origin)
            .map_err(|reason| reason_to_code(&reason))?;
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

    /// Store the proof metadata and the writer of an entry stored at
    /// `index`, and count it.
    ///
    /// The proof was verified on ingest; only its metadata is kept, without
    /// the proof bytes (about 250 KiB for a few KiB of entry).
    pub(super) fn store_extras(
        &self,
        candidate: &AppendCandidate<'_>,
        index: u64,
        writer: Option<&[u8]>,
    ) {
        self.metrics.inc_sectors_stored();
        let (pid, sid) = (candidate.program_id, candidate.sector_id);
        if let Some(proof) = candidate.shape_proof {
            let metadata = ShapeProof {
                proof_bytes: Vec::new(),
                ..proof.clone()
            };
            match grid_core::encode_canonical(&metadata) {
                Ok(buf) => {
                    if let Err(e) = self.storage.store_proof(pid, sid, index, &buf) {
                        warn!(error = %e, "failed to store shape proof");
                    }
                }
                Err(e) => warn!(error = %e, "failed to encode shape proof"),
            }
        }
        if let Some(writer) = writer {
            if let Err(e) = self.storage.store_writer(pid, sid, index, writer) {
                warn!(error = %e, "failed to store writer signature");
            }
        }
    }
}
