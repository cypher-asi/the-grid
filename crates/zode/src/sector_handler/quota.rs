//! Per-program storage quotas.
//!
//! Invariant: for every program whose usage is loaded, the counter is at
//! least the bytes of log entries actually stored for it on this node, as
//! long as every write reserves first. A writer reserves the entry's bytes
//! before it writes and releases them if the write fails or stores nothing
//! (a duplicate), so concurrent writers cannot overshoot the limit together.
//!
//! Usage is loaded lazily from storage the first time a program is seen. No
//! lock is held while storage is read.

use std::collections::HashMap;
use std::sync::Mutex;

use grid_core::ProgramId;
use grid_storage::{SectorStore, StorageError};

/// Why a reservation was refused.
#[derive(Debug)]
pub(crate) enum QuotaError {
    /// The program would exceed its byte quota.
    Exceeded { used: u64, max: u64 },
    /// Current usage could not be read from storage.
    Storage(StorageError),
}

/// Tracks bytes stored per program against an optional limit.
pub(crate) struct ProgramQuota {
    max_bytes: Option<u64>,
    usage: Mutex<HashMap<ProgramId, u64>>,
}

impl ProgramQuota {
    pub(crate) fn new(max_bytes: Option<u64>) -> Self {
        Self {
            max_bytes,
            usage: Mutex::new(HashMap::new()),
        }
    }

    /// Reserve `bytes` for `program_id`. On success the caller must either
    /// keep the reservation (the bytes were stored) or call [`release`].
    ///
    /// [`release`]: ProgramQuota::release
    pub(crate) fn reserve<S: SectorStore>(
        &self,
        storage: &S,
        program_id: &ProgramId,
        bytes: u64,
    ) -> Result<(), QuotaError> {
        let Some(max) = self.max_bytes else {
            return Ok(());
        };
        if !self.is_loaded(program_id) {
            let stored = storage
                .program_size_bytes(program_id)
                .map_err(QuotaError::Storage)?;
            self.lock().entry(*program_id).or_insert(stored);
        }
        let mut usage = self.lock();
        let used = usage.entry(*program_id).or_insert(0);
        let wanted = used.saturating_add(bytes);
        if wanted > max {
            return Err(QuotaError::Exceeded { used: *used, max });
        }
        *used = wanted;
        Ok(())
    }

    /// Give back a reservation whose bytes were not stored.
    pub(crate) fn release(&self, program_id: &ProgramId, bytes: u64) {
        if self.max_bytes.is_none() {
            return;
        }
        if let Some(used) = self.lock().get_mut(program_id) {
            *used = used.saturating_sub(bytes);
        }
    }

    fn is_loaded(&self, program_id: &ProgramId) -> bool {
        self.lock().contains_key(program_id)
    }

    /// A poisoned lock only means another thread panicked mid-update of a
    /// plain counter map; the map itself is still usable.
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<ProgramId, u64>> {
        self.usage
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}
