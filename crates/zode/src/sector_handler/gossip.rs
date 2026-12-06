//! Gossiped sector appends.
//!
//! Gossip comes from the network, so it always runs the remote checks: a
//! writer signature is mandatory (see [`super::policy`]).

use grid_core::GossipSectorAppend;
use grid_storage::SectorStore;
use tracing::warn;

use super::append::{encode_writer, stored_bytes};
use super::policy::AppendCandidate;
use super::{RequestOrigin, SectorRequestHandler};
use crate::types::{GossipAppendResult, GossipRejectReason};

impl<S: SectorStore> SectorRequestHandler<S> {
    /// Handle a gossip sector append, returning a detailed result.
    pub(crate) fn handle_gossip_append(&self, msg: &GossipSectorAppend) -> GossipAppendResult {
        let candidate = AppendCandidate::from_gossip(msg);
        if let Err(reason) = self.check_gossip(msg, &candidate) {
            return GossipAppendResult::Rejected(reason);
        }
        let writer = encode_writer(candidate.writer);
        let bytes = stored_bytes(&msg.payload, writer.as_deref());
        if let Err(reason) = self.reserve_quota(&msg.program_id, bytes) {
            if self.is_stored_duplicate(msg) {
                return GossipAppendResult::Duplicate;
            }
            return GossipAppendResult::Rejected(reason);
        }
        let result = self.store_gossip_append(msg, &candidate, writer.as_deref());
        if !matches!(result, GossipAppendResult::Stored) {
            self.quota.release(&msg.program_id, bytes);
        }
        result
    }

    fn check_gossip(
        &self,
        msg: &GossipSectorAppend,
        candidate: &AppendCandidate<'_>,
    ) -> Result<(), GossipRejectReason> {
        self.check_gossip_access(&msg.program_id, &msg.sector_id)?;
        if msg.payload.len() as u64 > self.limits.max_slot_size_bytes {
            self.metrics.inc_limit_rejection();
            return Err(GossipRejectReason::EntryTooLarge {
                size: msg.payload.len(),
                max: self.limits.max_slot_size_bytes,
            });
        }
        self.check_content(candidate, RequestOrigin::Remote)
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

    fn store_gossip_append(
        &self,
        msg: &GossipSectorAppend,
        candidate: &AppendCandidate<'_>,
        writer: Option<&[u8]>,
    ) -> GossipAppendResult {
        match self
            .storage
            .insert_at(&msg.program_id, &msg.sector_id, msg.index, &msg.payload)
        {
            Ok(true) => {
                self.store_extras(candidate, msg.index, writer);
                GossipAppendResult::Stored
            }
            Ok(false) => self.handle_index_conflict(msg, candidate, writer),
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
    fn handle_index_conflict(
        &self,
        msg: &GossipSectorAppend,
        candidate: &AppendCandidate<'_>,
        writer: Option<&[u8]>,
    ) -> GossipAppendResult {
        if self.is_stored_duplicate(msg) {
            return GossipAppendResult::Duplicate;
        }
        match self
            .storage
            .append(&msg.program_id, &msg.sector_id, &msg.payload)
        {
            Ok(new_index) => {
                self.store_extras(candidate, new_index, writer);
                GossipAppendResult::Stored
            }
            Err(e) => {
                warn!(error = %e, "gossip append (conflict fallback) failed");
                GossipAppendResult::Rejected(GossipRejectReason::StorageError {
                    detail: e.to_string(),
                })
            }
        }
    }
}
