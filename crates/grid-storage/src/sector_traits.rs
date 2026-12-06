use grid_core::{ProgramId, SectorId};

use crate::StorageError;

/// Statistics for the sector column family.
#[derive(Debug, Clone, Default)]
pub struct SectorStorageStats {
    /// Number of distinct sectors (unique program_id + sector_id pairs).
    pub sector_count: u64,
    /// Total number of log entries across all sectors.
    pub entry_count: u64,
    /// Approximate size of sector data in bytes.
    pub sector_size_bytes: u64,
}

/// Append-only log storage for encrypted sector entries.
///
/// Each sector is an ordered sequence of entries identified by
/// `(program_id, sector_id)`. Entries are indexed starting at 0.
/// Key layout: `pid(32B) || sid(32B) || index(8B big-endian)`.
pub trait SectorStore {
    /// Append an entry to the sector log. Returns the assigned index.
    fn append(
        &self,
        program_id: &ProgramId,
        sector_id: &SectorId,
        entry: &[u8],
    ) -> Result<u64, StorageError>;

    /// Store an entry at a specific index (for gossip replication).
    /// Returns `true` if stored, `false` if the index already exists.
    fn insert_at(
        &self,
        program_id: &ProgramId,
        sector_id: &SectorId,
        index: u64,
        entry: &[u8],
    ) -> Result<bool, StorageError>;

    /// Read log entries starting from `from_index`, up to `max_entries`.
    fn read_log(
        &self,
        program_id: &ProgramId,
        sector_id: &SectorId,
        from_index: u64,
        max_entries: usize,
    ) -> Result<Vec<Vec<u8>>, StorageError>;

    /// Like [`read_log`](Self::read_log) but returns `(index, entry)` pairs,
    /// so callers can track progress, and look up per-entry data such as
    /// writers, in sparse logs whose entries do not start at `from_index`.
    fn read_log_indexed(
        &self,
        program_id: &ProgramId,
        sector_id: &SectorId,
        from_index: u64,
        max_entries: usize,
    ) -> Result<Vec<(u64, Vec<u8>)>, StorageError>;

    /// Return the logical length of the sector log (max stored index + 1).
    fn log_length(&self, program_id: &ProgramId, sector_id: &SectorId)
        -> Result<u64, StorageError>;

    /// Sector storage statistics.
    fn sector_stats(&self) -> Result<SectorStorageStats, StorageError>;

    /// List all distinct program IDs that have at least one stored sector.
    fn list_programs(&self) -> Result<Vec<ProgramId>, StorageError>;

    /// List all sector IDs stored for a given program.
    fn list_sectors(&self, program_id: &ProgramId) -> Result<Vec<SectorId>, StorageError>;

    /// Total size in bytes of the log entries and their writer signatures
    /// stored for a program, across all of its sectors. Proofs are not
    /// counted.
    ///
    /// Used to enforce per-program storage quotas. There is deliberately no
    /// default implementation: a store that cannot report usage must say so
    /// explicitly rather than silently disabling the quota.
    fn program_size_bytes(&self, program_id: &ProgramId) -> Result<u64, StorageError>;

    /// Persist a proof blob for a given sector log entry.
    fn store_proof(
        &self,
        program_id: &ProgramId,
        sector_id: &SectorId,
        index: u64,
        proof: &[u8],
    ) -> Result<(), StorageError>;

    /// Persist the encoded writer signature of a sector log entry. Same key
    /// layout as the entries.
    fn store_writer(
        &self,
        program_id: &ProgramId,
        sector_id: &SectorId,
        index: u64,
        writer: &[u8],
    ) -> Result<(), StorageError>;

    /// Retrieve the encoded writer signature of a sector log entry, if any.
    fn get_writer(
        &self,
        program_id: &ProgramId,
        sector_id: &SectorId,
        index: u64,
    ) -> Result<Option<Vec<u8>>, StorageError>;

    /// Read a single entry at a specific index. Returns `None` if no entry
    /// exists at that index.
    fn get_entry(
        &self,
        program_id: &ProgramId,
        sector_id: &SectorId,
        index: u64,
    ) -> Result<Option<Vec<u8>>, StorageError>;

    /// Retrieve the proof blob for a given sector log entry, if any.
    fn get_proof(
        &self,
        program_id: &ProgramId,
        sector_id: &SectorId,
        index: u64,
    ) -> Result<Option<Vec<u8>>, StorageError>;

    /// Get a value from the service KV store.
    ///
    /// Key layout in the backing store: `program_id(32B) || key`.
    fn kv_get(
        &self,
        _program_id: &ProgramId,
        _key: &[u8],
    ) -> Result<Option<Vec<u8>>, StorageError> {
        Err(StorageError::Unsupported("kv_get".into()))
    }

    /// Put a value into the service KV store.
    fn kv_put(
        &self,
        _program_id: &ProgramId,
        _key: &[u8],
        _value: &[u8],
    ) -> Result<(), StorageError> {
        Err(StorageError::Unsupported("kv_put".into()))
    }

    /// Delete a key from the service KV store.
    fn kv_delete(&self, _program_id: &ProgramId, _key: &[u8]) -> Result<(), StorageError> {
        Err(StorageError::Unsupported("kv_delete".into()))
    }

    /// Check if a key exists in the service KV store.
    fn kv_contains(&self, _program_id: &ProgramId, _key: &[u8]) -> Result<bool, StorageError> {
        Err(StorageError::Unsupported("kv_contains".into()))
    }

    /// Scan the service KV store for keys matching a prefix.
    ///
    /// Returns up to `max_entries` key-value pairs whose user-facing key
    /// starts with `prefix`. Keys in the result have the `program_id` stripped.
    fn kv_prefix_scan(
        &self,
        _program_id: &ProgramId,
        _prefix: &[u8],
        _max_entries: u32,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, StorageError> {
        Err(StorageError::Unsupported("kv_prefix_scan".into()))
    }
}
