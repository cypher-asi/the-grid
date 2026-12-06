//! Channel messages: writing them in the channel's mode and reading them
//! back with their writer-signature status.
//!
//! Public channels store the plaintext [`ZMessage`] CBOR; encrypted
//! channels store it encrypted under the channel key with a shape proof.
//! The mode comes from the channel and the key from its access, so a
//! plaintext message can never be written to an encrypted channel.

use grid_core::{ChannelMode, ProgramId, SectorId};
use grid_crypto::SectorKey;
use grid_programs_interlink::{ChannelId, InterlinkDescriptor, ZMessage};
use grid_proof_groth16::Groth16ShapeProver;
use grid_storage::SectorStore;
use zid::MachineKeyPair;

use super::channels::ChannelEntry;
use super::keys::ChannelAccess;
use crate::interlink_auth::{decrypt_stored, verify_public_stored, SignedAppend};
use crate::state::DisplayMessage;

/// Entries read per storage call.
const READ_BATCH: usize = 64;

/// How a channel's stored entries are read.
#[derive(Clone)]
pub(crate) enum ChannelReader {
    /// Plaintext entries, checked with `sector_verify_public`.
    Public,
    /// Entries encrypted under the channel key.
    Encrypted(SectorKey),
}

impl ChannelReader {
    /// The reader for `access`, or `None` when the user cannot read the
    /// channel (not a member, or its key is not known yet).
    pub(crate) fn for_access(access: &ChannelAccess) -> Option<Self> {
        match access {
            ChannelAccess::Public => Some(Self::Public),
            ChannelAccess::Member { key, .. } => Some(Self::Encrypted(key.clone())),
            ChannelAccess::WaitingForKey
            | ChannelAccess::NotAMember(_)
            | ChannelAccess::KeyError(_) => None,
        }
    }

    /// Decode the stored entry at `index` and check its writer.
    pub(crate) fn read<S: SectorStore>(
        &self,
        storage: &S,
        program_id: &ProgramId,
        sector_id: &SectorId,
        index: u64,
        entry: &[u8],
    ) -> Result<DisplayMessage, String> {
        match self {
            Self::Public => verify_public_stored(storage, program_id, sector_id, index, entry),
            Self::Encrypted(key) => {
                decrypt_stored(storage, key, program_id, sector_id, index, entry)
            }
        }
    }
}

/// Messages read from one batch of a sector log.
pub(crate) struct ReadBatch {
    pub messages: Vec<DisplayMessage>,
    /// The first entry that could not be read, if any.
    pub first_error: Option<String>,
    /// The index after the last entry read; `from` when nothing was read.
    pub next: u64,
}

/// Read up to `max` entries from `from` (stored entries only; the log
/// may be sparse).
pub(crate) fn read_batch<S: SectorStore>(
    storage: &S,
    reader: &ChannelReader,
    program_id: &ProgramId,
    sector_id: &SectorId,
    from: u64,
    max: usize,
) -> ReadBatch {
    let indexed = storage
        .read_log_indexed(program_id, sector_id, from, max)
        .unwrap_or_default();
    let next = indexed.last().map_or(from, |(index, _)| index + 1);
    let mut messages = Vec::with_capacity(indexed.len());
    let mut first_error = None;
    for (index, entry) in &indexed {
        match reader.read(storage, program_id, sector_id, *index, entry) {
            Ok(msg) => messages.push(msg),
            Err(e) => {
                first_error.get_or_insert(e);
            }
        }
    }
    ReadBatch {
        messages,
        first_error,
        next,
    }
}

/// Read the messages stored in `from..to`, skipping unreadable entries.
pub(crate) fn read_range<S: SectorStore>(
    storage: &S,
    reader: &ChannelReader,
    program_id: &ProgramId,
    sector_id: &SectorId,
    from: u64,
    to: u64,
) -> Vec<DisplayMessage> {
    let mut messages = Vec::new();
    let mut cursor = from;
    while cursor < to {
        let want = usize::try_from(to - cursor).map_or(READ_BATCH, |n| n.min(READ_BATCH));
        let batch = read_batch(storage, reader, program_id, sector_id, cursor, want);
        if batch.next == cursor {
            break;
        }
        messages.extend(batch.messages.into_iter());
        cursor = batch.next;
    }
    messages
}

/// A message from `sender_did` in `channel_id`, stamped now.
pub(crate) fn new_message(sender_did: &str, channel_id: ChannelId, content: String) -> ZMessage {
    let timestamp_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    ZMessage {
        sender_did: sender_did.to_string(),
        channel_id,
        content,
        timestamp_ms,
    }
}

/// What an outgoing message needs besides its text.
pub(crate) struct Outgoing<'a> {
    pub signer: &'a MachineKeyPair,
    pub program_id: ProgramId,
    pub channel: &'a ChannelEntry,
    pub access: &'a ChannelAccess,
    pub prover: Option<&'a Groth16ShapeProver>,
}

impl Outgoing<'_> {
    /// Encode `msg` for the channel's mode and sign the append.
    pub(crate) fn append(&self, msg: &ZMessage) -> Result<SignedAppend, String> {
        let sector_id = self.channel.message_sector();
        let plaintext = msg
            .encode_canonical()
            .map_err(|e| format!("Encode failed: {e}"))?;
        match (self.channel.mode, self.access) {
            (ChannelMode::Public, ChannelAccess::Public) => {
                SignedAppend::public(self.signer, self.program_id, &sector_id, &plaintext)
            }
            (ChannelMode::Encrypted, ChannelAccess::Member { key, .. }) => {
                self.encrypted_append(&plaintext, key, sector_id)
            }
            (ChannelMode::Encrypted, ChannelAccess::NotAMember(_)) => {
                Err("You are not a member of this channel".into())
            }
            (ChannelMode::Encrypted, _) => Err("The channel key is not available yet".into()),
            (ChannelMode::Public, _) => {
                Err("Refusing to send: channel mode and key do not match".into())
            }
        }
    }

    fn encrypted_append(
        &self,
        plaintext: &[u8],
        key: &SectorKey,
        sector_id: SectorId,
    ) -> Result<SignedAppend, String> {
        let prover = self
            .prover
            .ok_or_else(|| "Proving keys still loading, try again shortly".to_string())?;
        let schema = InterlinkDescriptor::field_schema();
        let (ciphertext, proof) = grid_sdk::sector_encrypt_and_prove(
            plaintext,
            key,
            &self.program_id,
            &sector_id,
            prover,
            &schema,
        )
        .map_err(|e| format!("Encrypt+prove failed: {e}"))?;
        SignedAppend::sign(
            self.signer,
            self.program_id,
            sector_id,
            ciphertext,
            Some(proof),
        )
    }
}
