//! Per-channel keys for encrypted Interlink channels.
//!
//! An encrypted channel's messages are encrypted under a random
//! [`SectorKey`] made by the channel's creator. The key is wrapped to every
//! member with a signed ML-KEM-1024 [`KeyEnvelopeEntry`] (one per member,
//! the creator included) and published as a [`ChannelKeyRecord`] in the
//! channel's key sector ([`sector_id_for_channel_keys`]) as a public entry,
//! signed by the creator's machine key.
//!
//! Only members can open the key: a non-member has no envelope, and an
//! envelope only opens with the recipient's ML-KEM decapsulation key.
//! Readers must check that the record's writer signature was made by the
//! record's `creator_key` (see [`ChannelKeyRecord::creator_fingerprint`]),
//! so nobody else can publish a replacement key for the channel.
//!
//! Public channels have no key: their messages are plaintext and anyone can
//! read them.
//!
//! Size: the creator key is 4,173 bytes and each envelope about 6.3 KB, so
//! one record fits about 40 members in the 256 KB entry limit.

use grid_core::{CborType, ChannelMode, FieldDef, FieldSchema, GridError, ProgramId, SectorId};
use grid_crypto::{unwrap_sector_key, wrap_sector_key, KeyEnvelopeEntry, SectorKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zid::{Fingerprint, MachineKeyPair, MachinePublicKey};

use crate::interlink::{sector_id_for_channel, ChannelId};

const CHANNEL_KEYS_SECTOR_PREFIX: &[u8] = b"interlink/channel-keys/";

/// Errors creating or opening a channel key.
#[derive(Debug, thiserror::Error)]
pub enum ChannelKeyError {
    /// The record's creator key does not decode.
    #[error("channel key record: invalid creator key: {0}")]
    InvalidCreatorKey(zid::CryptoError),
    /// The caller holds no envelope in this record.
    #[error("not a member of this channel")]
    NotAMember,
    /// Wrapping or unwrapping an envelope failed.
    #[error("channel key envelope: {0}")]
    Envelope(#[from] grid_crypto::CryptoError),
}

/// The published key material of one encrypted channel.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChannelKeyRecord {
    /// The channel this key belongs to.
    pub channel_id: ChannelId,
    /// Increases each time the creator replaces the key.
    pub key_epoch: u64,
    /// The creator's encoded [`MachinePublicKey`]; it signs the envelopes
    /// and the record's append.
    #[serde(with = "serde_bytes")]
    pub creator_key: Vec<u8>,
    /// One envelope per member, the creator included.
    pub envelopes: Vec<KeyEnvelopeEntry>,
}

impl ChannelKeyRecord {
    /// Schema that public key-record entries must match.
    pub fn field_schema() -> FieldSchema {
        let field = |key: &str, value_type| FieldDef {
            key: key.into(),
            value_type,
            optional: false,
        };
        FieldSchema {
            program_name: "interlink-channel-keys".into(),
            version: 1,
            fields: vec![
                field("channel_id", CborType::ByteString),
                field("creator_key", CborType::ByteString),
                field("envelopes", CborType::Array),
                field("key_epoch", CborType::UnsignedInt),
            ],
        }
    }

    /// Fingerprint of the creator key, which must equal the writer of the
    /// record's append.
    pub fn creator_fingerprint(&self) -> Result<Fingerprint, ChannelKeyError> {
        Ok(self.creator_public_key()?.fingerprint())
    }

    fn creator_public_key(&self) -> Result<MachinePublicKey, ChannelKeyError> {
        MachinePublicKey::from_bytes(&self.creator_key).map_err(ChannelKeyError::InvalidCreatorKey)
    }

    /// Encode to canonical CBOR.
    pub fn encode_canonical(&self) -> Result<Vec<u8>, GridError> {
        grid_core::encode_canonical(self)
    }

    /// Decode from canonical CBOR.
    pub fn decode_canonical(bytes: &[u8]) -> Result<Self, GridError> {
        grid_core::decode_canonical(bytes)
    }
}

/// The sector holding a channel's [`ChannelKeyRecord`]s.
///
/// `SHA-256("interlink/channel-keys/" || channel_id)`.
pub fn sector_id_for_channel_keys(channel_id: &ChannelId) -> SectorId {
    let mut hasher = Sha256::new();
    hasher.update(CHANNEL_KEYS_SECTOR_PREFIX);
    hasher.update(channel_id.as_bytes());
    let hash: [u8; 32] = hasher.finalize().into();
    SectorId::from_bytes(hash.to_vec())
}

/// The sector id the envelopes are bound to: the channel's encrypted
/// channel sector.
fn wrap_context(channel_id: &ChannelId) -> SectorId {
    sector_id_for_channel(channel_id, ChannelMode::Encrypted)
}

/// Make a fresh random key for an encrypted channel and wrap it to the
/// creator and to `members`.
pub fn create_channel_key(
    channel_id: &ChannelId,
    program_id: &ProgramId,
    creator: &MachineKeyPair,
    members: &[MachinePublicKey],
) -> Result<(SectorKey, ChannelKeyRecord), ChannelKeyError> {
    let key = SectorKey::generate();
    let mut record = ChannelKeyRecord {
        channel_id: channel_id.clone(),
        key_epoch: 0,
        creator_key: creator.public_key().to_bytes(),
        envelopes: Vec::new(),
    };
    let creator_public = creator.public_key();
    add_members(
        &mut record,
        &key,
        program_id,
        creator,
        std::iter::once(&creator_public).chain(members),
    )?;
    Ok((key, record))
}

/// Wrap the existing channel key to more members. Members who already hold
/// an envelope are skipped.
pub fn add_members<'a>(
    record: &mut ChannelKeyRecord,
    key: &SectorKey,
    program_id: &ProgramId,
    creator: &MachineKeyPair,
    members: impl IntoIterator<Item = &'a MachinePublicKey>,
) -> Result<(), ChannelKeyError> {
    let context = wrap_context(&record.channel_id);
    for member in members {
        let fingerprint = member.fingerprint();
        if record
            .envelopes
            .iter()
            .any(|e| e.recipient_fingerprint() == fingerprint)
        {
            continue;
        }
        let envelope = wrap_sector_key(key, creator, member, program_id, &context)?;
        record.envelopes.push(envelope);
    }
    Ok(())
}

/// Open the channel key as member `me`. Fails for non-members and for any
/// envelope that was not signed by the record's creator.
pub fn open_channel_key(
    record: &ChannelKeyRecord,
    program_id: &ProgramId,
    me: &MachineKeyPair,
) -> Result<SectorKey, ChannelKeyError> {
    let creator = record.creator_public_key()?;
    let mine = me.public_key().fingerprint();
    let envelope = record
        .envelopes
        .iter()
        .find(|e| e.recipient_fingerprint() == mine)
        .ok_or(ChannelKeyError::NotAMember)?;
    let context = wrap_context(&record.channel_id);
    Ok(unwrap_sector_key(
        envelope, me, &creator, program_id, &context,
    )?)
}
