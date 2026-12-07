//! Per-channel keys for encrypted Interlink channels.
//!
//! An encrypted channel's messages are encrypted under a random
//! [`SectorKey`] made by the channel's creator. The key is wrapped to every
//! member with a signed ML-KEM-1024 [`KeyEnvelopeEntry`] (one per member,
//! the creator included) and published as a [`ChannelKeyRecord`] in the
//! channel's key sector ([`sector_id_for_channel_keys`]) as a public entry
//! signed by the creator's machine key.
//!
//! Only members can open the key: a non-member has no envelope, and an
//! envelope opens only with the recipient's ML-KEM decapsulation key.
//! Readers must check that the record's writer signature was made by the
//! record's `creator_key` ([`ChannelKeyRecord::creator_fingerprint`]), so
//! nobody else can publish a replacement key.
//!
//! Public channels have no key: their messages are plaintext that anyone
//! can read, still writer-signed.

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
    /// The caller's machine key differs from the signed record's creator.
    #[error("channel key record: creator key mismatch")]
    CreatorMismatch,
    /// The caller holds no envelope in this record.
    #[error("not a member of this channel")]
    NotAMember,
    /// Wrapping or unwrapping an envelope failed.
    #[error("channel key envelope: {0}")]
    Envelope(#[from] grid_crypto::CryptoError),
}

/// Decode a published machine key, dropping the unauthenticated capabilities
/// and epoch in the legacy encoding. New records use `MachinePublicKey::to_bytes`.
pub fn read_machine_public_key(bytes: &[u8]) -> Result<MachinePublicKey, zid::CryptoError> {
    if bytes.first() == Some(&zid::MachinePublicKeyV1::VERSION) {
        zid::MachinePublicKeyV1::from_bytes(bytes).map(zid::MachinePublicKeyV1::into_key)
    } else {
        MachinePublicKey::from_bytes(bytes)
    }
}

/// The published key material of one encrypted channel.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChannelKeyRecord {
    /// The channel this key belongs to.
    pub channel_id: ChannelId,
    /// Increases each time the creator replaces the key.
    pub key_epoch: u64,
    /// The creator's encoded [`MachinePublicKey`].
    #[serde(with = "serde_bytes")]
    pub creator_key: Vec<u8>,
    /// One envelope per member, the creator included.
    pub envelopes: Vec<KeyEnvelopeEntry>,
}

impl ChannelKeyRecord {
    /// Schema that public key-record entries match.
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

    /// Fingerprint of the creator key; it must equal the record append's
    /// writer.
    pub fn creator_fingerprint(&self) -> Result<Fingerprint, ChannelKeyError> {
        let key = self.creator_public_key()?;
        Ok(
            if self.creator_key.first() == Some(&zid::MachinePublicKeyV1::VERSION) {
                key.fingerprint_v2()
            } else {
                key.fingerprint()
            },
        )
    }

    /// Creator key without legacy metadata. Authenticate the record before use.
    pub fn creator_public_key(&self) -> Result<MachinePublicKey, ChannelKeyError> {
        read_machine_public_key(&self.creator_key).map_err(ChannelKeyError::InvalidCreatorKey)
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

/// The sector holding a channel's [`ChannelKeyRecord`]s:
/// `SHA-256("interlink/channel-keys/" || channel_id)`.
pub fn sector_id_for_channel_keys(channel_id: &ChannelId) -> SectorId {
    let mut hasher = Sha256::new();
    hasher.update(CHANNEL_KEYS_SECTOR_PREFIX);
    hasher.update(channel_id.as_bytes());
    let hash: [u8; 32] = hasher.finalize().into();
    SectorId::from_bytes(hash.to_vec())
}

/// Envelopes are bound to the channel's encrypted sector.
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
    let creator_public = creator.public_key();
    let mut record = ChannelKeyRecord {
        channel_id: channel_id.clone(),
        key_epoch: 0,
        creator_key: creator_public.to_bytes(),
        envelopes: Vec::new(),
    };
    let everyone = std::iter::once(&creator_public).chain(members);
    add_members(&mut record, &key, program_id, creator, everyone)?;
    Ok((key, record))
}

fn addressed_to(key: &MachinePublicKey) -> impl Fn(&KeyEnvelopeEntry) -> bool {
    let current = key.fingerprint();
    let historical = key.fingerprint_v2();
    move |envelope| match envelope.suite {
        grid_crypto::ENVELOPE_SUITE_V2 => envelope.recipient == historical,
        grid_crypto::ENVELOPE_SUITE_V3 => envelope.recipient == current,
        _ => false,
    }
}

/// Wrap the channel key to more members; existing members are skipped.
pub fn add_members<'a>(
    record: &mut ChannelKeyRecord,
    key: &SectorKey,
    program_id: &ProgramId,
    creator: &MachineKeyPair,
    members: impl IntoIterator<Item = &'a MachinePublicKey>,
) -> Result<(), ChannelKeyError> {
    let creator_key = creator.public_key();
    if creator_key != record.creator_public_key()? {
        return Err(ChannelKeyError::CreatorMismatch);
    }
    let context = wrap_context(&record.channel_id);
    for member in members {
        if record.envelopes.iter().any(addressed_to(member)) {
            continue;
        }
        let envelope = wrap_sector_key(key, creator, member, program_id, &context)?;
        record.envelopes.push(envelope);
    }
    record.creator_key = creator_key.to_bytes();
    Ok(())
}

/// Open the channel key as member `me`. Fails for non-members and for any
/// envelope not signed by the record's creator.
pub fn open_channel_key(
    record: &ChannelKeyRecord,
    program_id: &ProgramId,
    me: &MachineKeyPair,
) -> Result<SectorKey, ChannelKeyError> {
    let creator = record.creator_public_key()?;
    let mine = me.public_key();
    let is_mine = addressed_to(&mine);
    let envelope = record
        .envelopes
        .iter()
        .find(|e| is_mine(e))
        .ok_or(ChannelKeyError::NotAMember)?;
    let context = wrap_context(&record.channel_id);
    Ok(unwrap_sector_key(
        envelope, me, &creator, program_id, &context,
    )?)
}
