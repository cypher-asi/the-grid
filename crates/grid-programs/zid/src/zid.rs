use grid_core::{CborType, FieldDef, FieldSchema, GridError, ProgramId, ProofSystem};
use serde::{Deserialize, Serialize};

/// Maximum input size for ZID decode operations (64 KiB).
const MAX_INPUT_SIZE: usize = 64 * 1024;

/// ZID (Zero Identity) program descriptor.
///
/// Defines the identity program parameters. The `program_id` is derived
/// as `SHA-256(canonical_cbor(self))`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZidDescriptor {
    pub name: String,
    pub version: u32,
    pub proof_required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_system: Option<ProofSystem>,
}

impl ZidDescriptor {
    /// Create the canonical v1 ZID descriptor.
    pub fn v1() -> Self {
        Self {
            name: "zid".to_owned(),
            version: 1,
            proof_required: false,
            proof_system: None,
        }
    }

    /// Create the v2 descriptor with STARK shape proofs.
    pub fn v2() -> Self {
        Self {
            name: "zid".to_owned(),
            version: 2,
            proof_required: true,
            proof_system: Some(ProofSystem::Stark),
        }
    }

    /// Canonical field schema for ZID messages (v2+).
    pub fn field_schema() -> FieldSchema {
        FieldSchema {
            program_name: "zid".into(),
            version: 1,
            fields: vec![
                FieldDef {
                    key: "display_name".into(),
                    value_type: CborType::TextString,
                    optional: true,
                },
                FieldDef {
                    key: "owner_did".into(),
                    value_type: CborType::TextString,
                    optional: false,
                },
                FieldDef {
                    key: "owner_key".into(),
                    value_type: CborType::ByteString,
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
        if bytes.len() > MAX_INPUT_SIZE {
            return Err(GridError::InvalidPayload(format!(
                "ZidDescriptor input too large: {} > {MAX_INPUT_SIZE}",
                bytes.len(),
            )));
        }
        grid_core::decode_canonical(bytes)
    }
}

/// A ZID identity record (claim or update).
///
/// The record publishes the owner's full ML-DSA-87 key; the DID is only its
/// fingerprint. The record carries no inner signature: the owner's writer
/// signature on the sector append authenticates it (p3-write-auth).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZidMessage {
    /// `did:zid:` fingerprint DID of the identity owner.
    pub owner_did: String,
    /// Display name (optional).
    pub display_name: Option<String>,
    /// The owner's encoded [`zid::IdentityVerifyingKey`].
    #[serde(with = "serde_bytes")]
    pub owner_key: Vec<u8>,
    /// Timestamp of the claim (milliseconds since epoch).
    pub timestamp_ms: u64,
}

impl ZidMessage {
    /// Check that `owner_key` decodes and that its fingerprint is
    /// `owner_did` (constant-time comparison).
    pub fn verify_owner(&self) -> Result<(), GridError> {
        let key = ::zid::IdentityVerifyingKey::from_bytes(&self.owner_key)
            .map_err(|e| GridError::InvalidPayload(format!("ZID owner_key: {e}")))?;
        let claimed = ::zid::Fingerprint::from_did(&self.owner_did)
            .map_err(|e| GridError::InvalidPayload(format!("ZID owner_did: {e}")))?;
        if key.fingerprint() == claimed || key.fingerprint_v2() == claimed {
            Ok(())
        } else {
            Err(GridError::InvalidPayload(
                "ZID owner_key does not match owner_did".into(),
            ))
        }
    }

    /// Encode to canonical CBOR bytes.
    pub fn encode_canonical(&self) -> Result<Vec<u8>, GridError> {
        grid_core::encode_canonical(self)
    }

    /// Decode from canonical CBOR bytes.
    pub fn decode_canonical(bytes: &[u8]) -> Result<Self, GridError> {
        if bytes.len() > MAX_INPUT_SIZE {
            return Err(GridError::InvalidPayload(format!(
                "ZidMessage input too large: {} > {MAX_INPUT_SIZE}",
                bytes.len(),
            )));
        }
        grid_core::decode_canonical(bytes)
    }
}

const OWNER_SECTOR_PREFIX: &[u8] = b"did/";

/// The sector holding the ZID records of `did`: `SHA-256("did/" || did)`.
///
/// Matches the key hashing of `grid_service::ProgramStore`, so the identity
/// service reads records stored here under the key `did/<did>`.
pub fn sector_id_for_owner(did: &str) -> grid_core::SectorId {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(OWNER_SECTOR_PREFIX);
    hasher.update(did.as_bytes());
    let hash: [u8; 32] = hasher.finalize().into();
    grid_core::SectorId::from_bytes(hash.to_vec())
}
