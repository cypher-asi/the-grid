use grid_core::{CborType, FieldDef, FieldSchema, GridError, ProgramId, ProofSystem, SectorId};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zid::{Fingerprint, IdentityVerifyingKey};

/// Maximum input size for ZID decode operations (64 KiB).
const MAX_INPUT_SIZE: usize = 64 * 1024;

/// Prefix of the key a ZID record is stored under (`did/<did>`).
const OWNER_KEY_PREFIX: &[u8] = b"did/";

/// The sector that holds the ZID records of `did`:
/// `SHA-256("did/" || did)`.
///
/// This is the sector `grid_service::ProgramStore` uses for the key
/// `did/<did>` (it maps a key to `SHA-256(key)`), so the identity service
/// resolves a DID from it. The zode's owner-only write policy lets only the
/// writer whose fingerprint DID is `did` append here.
pub fn sector_id_for_owner(did: &str) -> SectorId {
    let mut hasher = Sha256::new();
    hasher.update(OWNER_KEY_PREFIX);
    hasher.update(did.as_bytes());
    let hash: [u8; 32] = hasher.finalize().into();
    SectorId::from_bytes(hash.to_vec())
}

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

    /// Create the v2 descriptor with Groth16 shape proofs.
    pub fn v2() -> Self {
        Self {
            name: "zid".to_owned(),
            version: 2,
            proof_required: true,
            proof_system: Some(ProofSystem::Groth16),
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

/// A ZID identity message (claim or update).
///
/// The record publishes the owner's full ML-DSA-87 identity verifying key;
/// `owner_did` is its `did:zid:` fingerprint. The message carries no inner
/// signature: an ML-DSA-87 signature (4,627 bytes) next to the key would not
/// fit the 4 KB Groth16 proof bucket. Authenticity comes from the ML-DSA-87
/// writer signature on the sector append (p3-write-auth).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZidMessage {
    /// `did:zid:` fingerprint DID of the identity owner.
    pub owner_did: String,
    /// The owner's encoded `zid::IdentityVerifyingKey`
    /// (`IdentityVerifyingKey::to_bytes()`).
    #[serde(with = "serde_bytes")]
    pub owner_key: Vec<u8>,
    /// Display name (optional).
    pub display_name: Option<String>,
    /// Timestamp of the claim (milliseconds since epoch).
    pub timestamp_ms: u64,
}

impl ZidMessage {
    /// Check that `owner_key` decodes as an identity verifying key and that
    /// its fingerprint is the one `owner_did` names (constant-time compare).
    pub fn verify_owner(&self) -> Result<(), GridError> {
        let key = IdentityVerifyingKey::from_bytes(&self.owner_key)
            .map_err(|e| GridError::InvalidPayload(format!("ZID owner_key: {e}")))?;
        let claimed = Fingerprint::from_did(&self.owner_did)
            .map_err(|e| GridError::InvalidPayload(format!("ZID owner_did: {e}")))?;
        if key.fingerprint() == claimed {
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
