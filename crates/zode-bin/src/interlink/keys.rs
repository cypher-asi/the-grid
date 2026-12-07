//! Opening an encrypted channel's key from its key sector.
//!
//! The key sector holds the channel's [`ChannelKeyRecord`]s as public,
//! writer-signed entries. The record in use is the latest one written by
//! the channel's creator (`grid_sdk::latest_channel_key_record_by`); the
//! creator is the one pinned in the channel list, or else the writer of the
//! first valid record (trust on first use). The key is opened from the
//! user's envelope in that record and kept only in memory.

use std::sync::Arc;

use grid_core::{ProgramId, SectorId, WriterSignature};
use grid_programs_interlink::interlink::ChannelId;
use grid_programs_interlink::{
    open_channel_key, sector_id_for_channel_keys, ChannelKeyError, ChannelKeyRecord,
};
use grid_storage::{RocksStorage, SectorStore};
use tokio::sync::mpsc::{Receiver, Sender};
use zid::{Fingerprint, MachineKeyPair, MachinePublicKey};

use super::state::KeyUpdate;
use crate::interlink_auth::decode_writer;

/// All entries of a key sector with their stored writers, in log order.
/// A stored writer that does not decode counts as missing.
pub(crate) fn read_key_entries(
    storage: &RocksStorage,
    program_id: &ProgramId,
    sector_id: &SectorId,
) -> Vec<(Vec<u8>, Option<WriterSignature>)> {
    const BATCH: usize = 64;
    let mut entries = Vec::new();
    let mut cursor = 0;
    loop {
        let batch = storage
            .read_log_indexed(program_id, sector_id, cursor, BATCH)
            .unwrap_or_default();
        let Some(&(last, _)) = batch.last() else {
            break;
        };
        for (index, entry) in batch {
            let writer = storage
                .get_writer(program_id, sector_id, index)
                .ok()
                .flatten()
                .and_then(|bytes| decode_writer(&bytes).ok());
            entries.push((entry, writer));
        }
        cursor = last + 1;
    }
    entries
}

/// Pick the channel's key record among `entries` and open it as `me`.
pub(crate) fn resolve_key(
    entries: &[(Vec<u8>, Option<WriterSignature>)],
    program_id: &ProgramId,
    channel_id: &ChannelId,
    pinned_creator: Option<&Fingerprint>,
    me: &MachineKeyPair,
) -> KeyUpdate {
    let sector_id = sector_id_for_channel_keys(channel_id);
    let creator = match pinned_creator {
        Some(creator) => *creator,
        None => {
            match grid_sdk::first_channel_key_creator(entries, program_id, &sector_id, channel_id) {
                Some(creator) => creator,
                None => return KeyUpdate::NoRecord,
            }
        }
    };
    let Some(record) = grid_sdk::latest_channel_key_record_by(
        entries, program_id, &sector_id, channel_id, &creator,
    ) else {
        return KeyUpdate::NoRecord;
    };
    match open_channel_key(&record, program_id, me) {
        Ok(key) => KeyUpdate::Open {
            key: Arc::new(key),
            record,
            creator,
        },
        Err(ChannelKeyError::NotAMember) => KeyUpdate::NotAMember { record, creator },
        Err(e) => KeyUpdate::Error(format!("Cannot open the channel key: {e}")),
    }
}

/// Parse only the recipient address. The strict v1 reader discards the
/// unauthenticated capability and epoch claims; v2 carries no claims.
pub(crate) fn parse_member_key(text: &str) -> Result<MachinePublicKey, String> {
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() {
        return Err("Paste the member's machine public key (hex).".into());
    }
    let bytes = hex::decode(&compact).map_err(|e| format!("Not valid hex: {e}"))?;
    grid_programs_interlink::read_machine_public_key(&bytes)
        .map_err(|e| format!("Not a machine public key: {e}"))
}

/// DIDs of the members a record wraps the key to, creator included.
pub(crate) fn member_dids(record: &ChannelKeyRecord) -> Vec<String> {
    record
        .envelopes
        .iter()
        .map(|e| e.recipient_fingerprint().to_did())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recipient_encodings_are_addresses_only_and_must_be_exact() {
        let key = zid::testkit::derive_machine_keypair_from_seed(
            &[3; 32],
            zid::IdentityId::new([1; 16]),
            zid::MachineId::new([2; 16]),
            1,
            zid::MachineKeyCapabilities::ENCRYPT,
        )
        .unwrap()
        .public_key();
        let mut v1 = vec![zid::MachinePublicKeyV1::VERSION];
        v1.extend(key.ml_dsa_bytes());
        v1.extend(key.ml_kem_bytes());
        // Both metadata fields are untrusted; even a SIGN-only claim has
        // no bearing on whether this address can receive an envelope.
        v1.extend(zid::MachineKeyCapabilities::SIGN.bits().to_le_bytes());
        v1.extend(u64::MAX.to_le_bytes());
        for mut bytes in [key.to_bytes(), v1] {
            assert_eq!(parse_member_key(&hex::encode(&bytes)).unwrap(), key);
            bytes.push(0);
            assert!(parse_member_key(&hex::encode(&bytes)).is_err());
            bytes.truncate(bytes.len() - 2);
            assert!(parse_member_key(&hex::encode(&bytes)).is_err());
        }
    }
}

/// What a key watcher watches.
pub(super) struct KeyWatch {
    pub program_id: ProgramId,
    pub channel_id: ChannelId,
    pub pinned_creator: Option<Fingerprint>,
    pub me: Arc<MachineKeyPair>,
}

/// Watch the key sector of a channel and report the key whenever the record
/// in use changes. Stops when `update_tx`'s receiver is dropped.
pub(super) fn spawn_key_watcher(
    rt: &tokio::runtime::Runtime,
    storage: Arc<RocksStorage>,
    watch: KeyWatch,
    update_tx: Sender<KeyUpdate>,
    mut refresh_rx: Receiver<()>,
) {
    let KeyWatch {
        program_id,
        channel_id,
        pinned_creator,
        me,
    } = watch;
    rt.spawn(async move {
        let sector_id = sector_id_for_channel_keys(&channel_id);
        let mut pinned = pinned_creator;
        let mut last_len = None;
        let mut last_record: Option<ChannelKeyRecord> = None;
        let mut sent_any = false;
        while !update_tx.is_closed() {
            let len = storage.log_length(&program_id, &sector_id).unwrap_or(0);
            if last_len != Some(len) {
                last_len = Some(len);
                let job = {
                    let (storage, sector_id, channel_id, me) = (
                        Arc::clone(&storage),
                        sector_id.clone(),
                        channel_id.clone(),
                        Arc::clone(&me),
                    );
                    move || {
                        let entries = read_key_entries(&storage, &program_id, &sector_id);
                        resolve_key(&entries, &program_id, &channel_id, pinned.as_ref(), &me)
                    }
                };
                let Ok(update) = tokio::task::spawn_blocking(job).await else {
                    break;
                };
                let record = match &update {
                    KeyUpdate::NotAMember { record, creator }
                    | KeyUpdate::Open {
                        record, creator, ..
                    } => {
                        pinned.get_or_insert(*creator);
                        Some(record.clone())
                    }
                    KeyUpdate::NoRecord | KeyUpdate::Error(_) => None,
                };
                if !sent_any || record != last_record {
                    sent_any = true;
                    last_record = record;
                    if update_tx.send(update).await.is_err() {
                        break;
                    }
                }
            }
            tokio::select! {
                refresh = refresh_rx.recv() => {
                    if refresh.is_none() {
                        break;
                    }
                }
                _ = tokio::time::sleep(std::time::Duration::from_secs(2)) => {}
            }
        }
    });
}
