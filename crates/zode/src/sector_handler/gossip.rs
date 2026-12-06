//! Gossiped sector appends.

use grid_core::GossipSectorAppend;
use grid_storage::SectorStore;
use tracing::warn;

use super::quota::QuotaError;
use super::SectorRequestHandler;
use crate::types::{GossipAppendResult, GossipRejectReason};

impl<S: SectorStore> SectorRequestHandler<S> {
    /// Handle a gossip sector append, returning a detailed result.
    pub(crate) fn handle_gossip_append(&self, msg: &GossipSectorAppend) -> GossipAppendResult {
        if let Err(reason) = self.check_gossip_access(&msg.program_id, &msg.sector_id) {
            return GossipAppendResult::Rejected(reason);
        }
        if msg.payload.len() as u64 > self.limits.max_slot_size_bytes {
            self.metrics.inc_limit_rejection();
            return GossipAppendResult::Rejected(GossipRejectReason::EntryTooLarge {
                size: msg.payload.len(),
                max: self.limits.max_slot_size_bytes,
            });
        }
        if let Err(reason) =
            self.verify_proof_detailed(&msg.program_id, &msg.payload, msg.shape_proof.as_ref())
        {
            return GossipAppendResult::Rejected(reason);
        }
        if let Err(reason) = self.reserve_gossip_quota(msg) {
            if self.is_stored_duplicate(msg) {
                return GossipAppendResult::Duplicate;
            }
            return GossipAppendResult::Rejected(reason);
        }
        let result = self.store_gossip_append(msg);
        if !matches!(result, GossipAppendResult::Stored) {
            self.quota
                .release(&msg.program_id, msg.payload.len() as u64);
        }
        result
    }

    /// Whether this exact payload is already stored at the message's index
    /// (a gossip retry). Used so a program at its quota still reports
    /// retries as duplicates rather than quota rejections.
    fn is_stored_duplicate(&self, msg: &GossipSectorAppend) -> bool {
        matches!(
            self.storage.get_entry(&msg.program_id, &msg.sector_id, msg.index),
            Ok(Some(ref data)) if data == &msg.payload
        )
    }

    fn reserve_gossip_quota(&self, msg: &GossipSectorAppend) -> Result<(), GossipRejectReason> {
        let bytes = msg.payload.len() as u64;
        match self.quota.reserve(&*self.storage, &msg.program_id, bytes) {
            Ok(()) => Ok(()),
            Err(QuotaError::Exceeded { used, max }) => {
                self.metrics.inc_limit_rejection();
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

    fn store_gossip_append(&self, msg: &GossipSectorAppend) -> GossipAppendResult {
        match self
            .storage
            .insert_at(&msg.program_id, &msg.sector_id, msg.index, &msg.payload)
        {
            Ok(true) => {
                self.metrics.inc_sectors_stored();
                self.store_proof_at(msg, msg.index);
                GossipAppendResult::Stored
            }
            Ok(false) => self.handle_index_conflict(msg),
            Err(e) => {
                warn!(error = %e, "gossip append store failed");
                GossipAppendResult::Rejected(GossipRejectReason::StorageError {
                    detail: e.to_string(),
                })
            }
        }
    }

    /// When `insert_at` returns false, check whether the existing entry at
    /// that index is identical (true duplicate from gossip retry) or a
    /// different message (multi-writer index conflict). On conflict, fall
    /// back to `append()` so the message is not lost.
    fn handle_index_conflict(&self, msg: &GossipSectorAppend) -> GossipAppendResult {
        let existing = self
            .storage
            .get_entry(&msg.program_id, &msg.sector_id, msg.index);

        match existing {
            Ok(Some(ref data)) if data == &msg.payload => GossipAppendResult::Duplicate,
            _ => match self
                .storage
                .append(&msg.program_id, &msg.sector_id, &msg.payload)
            {
                Ok(new_index) => {
                    self.metrics.inc_sectors_stored();
                    self.store_proof_at(msg, new_index);
                    GossipAppendResult::Stored
                }
                Err(e) => {
                    warn!(error = %e, "gossip append (conflict fallback) failed");
                    GossipAppendResult::Rejected(GossipRejectReason::StorageError {
                        detail: e.to_string(),
                    })
                }
            },
        }
    }

    fn store_proof_at(&self, msg: &GossipSectorAppend, index: u64) {
        if let Some(ref proof) = msg.shape_proof {
            self.store_proof(&msg.program_id, &msg.sector_id, index, proof);
        }
    }
}
