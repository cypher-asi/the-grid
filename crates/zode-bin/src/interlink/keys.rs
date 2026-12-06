//! Keys of encrypted channels: creating them, finding the record to trust
//! in the local key sector, opening it as a member and adding members.
//!
//! The record lives in the channel's key sector as a public entry signed by
//! its creator; it reaches this zode by the creator's own append, by gossip
//! or by catch-up. Only the record chosen by
//! [`grid_sdk::latest_channel_key_record`] is used, so a record written by
//! anyone but its creator, or by a creator other than the pinned one, is
//! never opened.

use grid_core::{ProgramId, SectorId};
use grid_crypto::SectorKey;
use grid_programs_interlink::{
    add_members, create_channel_key, open_channel_key, sector_id_for_channel_keys, ChannelId,
    ChannelKeyError, ChannelKeyRecord,
};
use grid_storage::SectorStore;
use zid::{Fingerprint, MachineKeyPair, MachinePublicKey};

use crate::interlink_auth::{load_writer, SignedAppend};

/// Most key-sector entries read when looking for the record.
const MAX_RECORDS_READ: u64 = 4096;
/// Entries read per storage call.
const READ_BATCH: usize = 64;
/// Largest record the zode stores (its slot size limit).
const MAX_RECORD_SIZE: usize = 256 * 1024;

/// What the user can do in a channel.
#[derive(Clone)]
pub(crate) enum ChannelAccess {
    /// A public channel: anyone reads and writes plaintext.
    Public,
    /// Encrypted, and no record of its key has been seen yet.
    WaitingForKey,
    /// Encrypted, and the trusted record holds no envelope for the user.
    NotAMember(ChannelKeyRecord),
    /// Encrypted, and the user opened the key.
    Member {
        key: SectorKey,
        record: ChannelKeyRecord,
    },
    /// Encrypted, and the user's envelope did not open.
    KeyError(String),
}

impl ChannelAccess {
    /// The trusted key record, if one was found.
    pub(crate) fn record(&self) -> Option<&ChannelKeyRecord> {
        match self {
            Self::NotAMember(record) | Self::Member { record, .. } => Some(record),
            Self::Public | Self::WaitingForKey | Self::KeyError(_) => None,
        }
    }
}

/// The channel's key sector.
pub(crate) fn key_sector(channel_id: &ChannelId) -> SectorId {
    sector_id_for_channel_keys(channel_id)
}

/// The record to trust among the records stored for `channel_id`, with
/// `pinned_creator` (when known) as the only accepted creator.
pub(crate) fn stored_key_record<S: SectorStore>(
    storage: &S,
    program_id: &ProgramId,
    channel_id: &ChannelId,
    pinned_creator: Option<&Fingerprint>,
) -> Option<ChannelKeyRecord> {
    let sector_id = key_sector(channel_id);
    let mut entries = Vec::new();
    let mut cursor = 0u64;
    while cursor < MAX_RECORDS_READ {
        let batch = storage
            .read_log_indexed(program_id, &sector_id, cursor, READ_BATCH)
            .unwrap_or_default();
        let Some(&(last, _)) = batch.last() else {
            break;
        };
        for (index, entry) in batch {
            let writer = load_writer(storage, program_id, &sector_id, index);
            entries.push((entry, writer));
        }
        cursor = last + 1;
    }
    grid_sdk::latest_channel_key_record(
        channel_id,
        program_id,
        pinned_creator,
        entries.iter().map(|(e, w)| (e.as_slice(), w.as_ref())),
    )
}

/// The user's access given the trusted record (if any).
pub(crate) fn access_for(
    record: Option<ChannelKeyRecord>,
    program_id: &ProgramId,
    me: &MachineKeyPair,
) -> ChannelAccess {
    let Some(record) = record else {
        return ChannelAccess::WaitingForKey;
    };
    match open_channel_key(&record, program_id, me) {
        Ok(key) => ChannelAccess::Member { key, record },
        Err(ChannelKeyError::NotAMember) => ChannelAccess::NotAMember(record),
        Err(e) => ChannelAccess::KeyError(e.to_string()),
    }
}

/// Make a fresh key for a new encrypted channel with `creator` as its only
/// member, and the signed append that publishes its record.
pub(crate) fn new_channel_key(
    channel_id: &ChannelId,
    program_id: ProgramId,
    creator: &MachineKeyPair,
) -> Result<(SectorKey, ChannelKeyRecord, SignedAppend), String> {
    let (key, record) = create_channel_key(channel_id, &program_id, creator, &[])
        .map_err(|e| format!("Create channel key: {e}"))?;
    let append = record_append(creator, program_id, &record)?;
    Ok((key, record, append))
}

/// Wrap `key` to `member` in a copy of `record` (same key, same epoch) and
/// return it with the signed append that republishes it. Only the
/// record's creator can do this: other members' records are ignored.
pub(crate) fn with_member(
    record: &ChannelKeyRecord,
    key: &SectorKey,
    program_id: ProgramId,
    creator: &MachineKeyPair,
    member: &MachinePublicKey,
) -> Result<(ChannelKeyRecord, SignedAppend), String> {
    if !is_creator(record, creator) {
        return Err("Only the channel's creator can add members".into());
    }
    let fingerprint = member.fingerprint();
    if record
        .envelopes
        .iter()
        .any(|e| e.recipient_fingerprint() == fingerprint)
    {
        return Err("That key is already a member".into());
    }
    let mut updated = record.clone();
    add_members(&mut updated, key, &program_id, creator, [member])
        .map_err(|e| format!("Add member: {e}"))?;
    let append = record_append(creator, program_id, &updated)?;
    Ok((updated, append))
}

/// Whether `me` created `record`.
pub(crate) fn is_creator(record: &ChannelKeyRecord, me: &MachineKeyPair) -> bool {
    record
        .creator_fingerprint()
        .is_ok_and(|creator| creator == me.public_key().fingerprint())
}

/// Parse a member key pasted as the hex of `MachinePublicKey::to_bytes()`.
pub(crate) fn parse_member_key(hex_key: &str) -> Result<MachinePublicKey, String> {
    let compact: String = hex_key.chars().filter(|c| !c.is_whitespace()).collect();
    let bytes = hex::decode(&compact).map_err(|e| format!("Member key is not hex: {e}"))?;
    MachinePublicKey::from_bytes(&bytes).map_err(|e| format!("Invalid member key: {e}"))
}

/// Hex of the user's machine public key, as members paste it.
pub(crate) fn public_key_hex(me: &MachineKeyPair) -> String {
    hex::encode(me.public_key().to_bytes())
}

/// The signed public append of `record` to its key sector.
fn record_append(
    creator: &MachineKeyPair,
    program_id: ProgramId,
    record: &ChannelKeyRecord,
) -> Result<SignedAppend, String> {
    let request = grid_sdk::channel_key_record_request(creator, &program_id, record)
        .map_err(|e| format!("Sign channel key record: {e}"))?;
    if request.entry.len() > MAX_RECORD_SIZE {
        return Err("The channel is full: its key record would exceed 256 KB".into());
    }
    SignedAppend::from_request(request)
}
