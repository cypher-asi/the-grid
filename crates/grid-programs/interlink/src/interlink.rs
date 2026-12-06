use grid_core::{
    CborType, ChannelMode, FieldDef, FieldSchema, GridError, ProgramId, ProofSystem, SectorId,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Maximum Interlink message size (64 KiB).
pub const MAX_MESSAGE_SIZE: usize = 64 * 1024;

const CHANNEL_SECTOR_PREFIX: &[u8] = b"interlink/channel/";
const MESSAGE_SECTOR_PREFIX: &[u8] = b"interlink/msg/";

/// Interlink program descriptor.
///
/// Defines the chat program parameters. The `program_id` is derived
/// as `SHA-256(canonical_cbor(self))`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterlinkDescriptor {
    pub name: String,
    pub version: u32,
    pub proof_required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_system: Option<ProofSystem>,
}

impl InterlinkDescriptor {
    /// Create the canonical v1 Interlink descriptor.
    pub fn v1() -> Self {
        Self {
            name: "interlink".to_owned(),
            version: 1,
            proof_required: false,
            proof_system: None,
        }
    }

    /// Create the v2 descriptor with Groth16 shape proofs.
    pub fn v2() -> Self {
        Self {
            name: "interlink".to_owned(),
            version: 2,
            proof_required: true,
            proof_system: Some(ProofSystem::Groth16),
        }
    }

    /// Canonical field schema for Interlink messages (v2+).
    pub fn field_schema() -> FieldSchema {
        FieldSchema {
            program_name: "interlink".into(),
            version: 1,
            fields: vec![
                FieldDef {
                    key: "channel_id".into(),
                    value_type: CborType::ByteString,
                    optional: false,
                },
                FieldDef {
                    key: "content".into(),
                    value_type: CborType::TextString,
                    optional: false,
                },
                FieldDef {
                    key: "sender_did".into(),
                    value_type: CborType::TextString,
                    optional: false,
                },
                FieldDef {
                    key: "timestamp_ms".into(),
                    value_type: CborType::UnsignedInt,
                    optional: false,
                },
            ],
        }
    }

    /// Derive the ProgramId from this descriptor.
    pub fn program_id(&self) -> Result<ProgramId, GridError> {
        let canonical = self.encode_canonical()?;
        Ok(ProgramId::from_descriptor_bytes(&canonical))
    }

    /// Build the GossipSub topic string.
    pub fn topic(&self) -> Result<String, GridError> {
        Ok(grid_core::program_topic(&self.program_id()?))
    }

    /// Encode to canonical CBOR bytes.
    pub fn encode_canonical(&self) -> Result<Vec<u8>, GridError> {
        grid_core::encode_canonical(self)
    }

    /// Decode from canonical CBOR bytes.
    pub fn decode_canonical(bytes: &[u8]) -> Result<Self, GridError> {
        if bytes.len() > MAX_MESSAGE_SIZE {
            return Err(GridError::InvalidPayload(format!(
                "InterlinkDescriptor input too large: {} > {}",
                bytes.len(),
                MAX_MESSAGE_SIZE
            )));
        }
        grid_core::decode_canonical(bytes)
    }
}

/// Logical channel identifier for Interlink.
///
/// Chat messages use per-message sectors via [`sector_id_for_message`].
/// The legacy per-channel sector ID is retained for non-chat uses.
///
/// A channel is either encrypted or public ([`ChannelMode`]); the mode is
/// part of every sector id derived for it, so the encrypted and the public
/// channel of the same name never share a sector.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ChannelId(#[serde(with = "serde_bytes")] Vec<u8>);

impl ChannelId {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn from_str_id(s: &str) -> Self {
        Self(s.as_bytes().to_vec())
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Derive the SectorId of this channel in `mode`; see
    /// [`sector_id_for_channel`].
    pub fn sector_id(&self, mode: ChannelMode) -> SectorId {
        sector_id_for_channel(self, mode)
    }
}

/// Derive a deterministic SectorId for a channel in a given mode.
///
/// `SHA-256("interlink/channel/" || mode (1) || channel_id_bytes)`.
pub fn sector_id_for_channel(channel_id: &ChannelId, mode: ChannelMode) -> SectorId {
    let mut hasher = Sha256::new();
    hasher.update(CHANNEL_SECTOR_PREFIX);
    hasher.update([mode.as_u8()]);
    hasher.update(channel_id.as_bytes());
    let hash: [u8; 32] = hasher.finalize().into();
    SectorId::from_bytes(hash.to_vec())
}

/// Derive a unique write-once SectorId for a single chat message.
///
/// `SHA-256("interlink/msg/" || mode (1) || channel_id || "/" ||
/// timestamp_ms_le || "/" || sender_did)`. Practically collision-free:
/// unique per sender per millisecond per channel and mode.
pub fn sector_id_for_message(
    channel_id: &ChannelId,
    mode: ChannelMode,
    timestamp_ms: u64,
    sender_did: &str,
) -> SectorId {
    let mut hasher = Sha256::new();
    hasher.update(MESSAGE_SECTOR_PREFIX);
    hasher.update([mode.as_u8()]);
    hasher.update(channel_id.as_bytes());
    hasher.update(b"/");
    hasher.update(timestamp_ms.to_le_bytes());
    hasher.update(b"/");
    hasher.update(sender_did.as_bytes());
    let hash: [u8; 32] = hasher.finalize().into();
    SectorId::from_bytes(hash.to_vec())
}

/// An Interlink message.
///
/// Size limit: [`MAX_MESSAGE_SIZE`] (64 KiB) for the canonical CBOR encoding.
/// The message carries no inner signature: an ML-DSA-87 signature (4,627
/// bytes) does not fit the 4 KB Groth16 proof bucket. Authenticity comes
/// from the ML-DSA-87 writer signature on the sector append (p3-write-auth).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZMessage {
    /// `did:zid:` fingerprint DID of the sender.
    pub sender_did: String,
    /// Channel this message belongs to.
    pub channel_id: ChannelId,
    /// Message content (UTF-8 text).
    pub content: String,
    /// Timestamp (milliseconds since epoch).
    pub timestamp_ms: u64,
}

impl ZMessage {
    /// Encode to canonical CBOR bytes, enforcing the size limit.
    pub fn encode_canonical(&self) -> Result<Vec<u8>, GridError> {
        let bytes = grid_core::encode_canonical(self)?;
        if bytes.len() > MAX_MESSAGE_SIZE {
            return Err(GridError::InvalidPayload(format!(
                "ZMessage exceeds max size: {} > {}",
                bytes.len(),
                MAX_MESSAGE_SIZE
            )));
        }
        Ok(bytes)
    }

    /// Decode from canonical CBOR bytes.
    pub fn decode_canonical(bytes: &[u8]) -> Result<Self, GridError> {
        if bytes.len() > MAX_MESSAGE_SIZE {
            return Err(GridError::InvalidPayload(format!(
                "ZMessage input too large: {} > {}",
                bytes.len(),
                MAX_MESSAGE_SIZE
            )));
        }
        grid_core::decode_canonical(bytes)
    }
}

/// Reserved test channel ID for zode-bin test traffic.
pub const TEST_CHANNEL_ID: &str = "INTERLINK-MAIN";
