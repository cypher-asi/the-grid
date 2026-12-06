use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use subtle::{Choice, ConstantTimeEq};

use crate::GridError;

/// Content identifier: `SHA-256(ciphertext)`.
///
/// 32-byte content-addressed identifier derived from the stored ciphertext.
/// Same ciphertext always produces the same Cid. Hex-encoded in logs and APIs.
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Cid(#[serde(with = "serde_bytes")] [u8; 32]);

impl Cid {
    /// Derive a Cid from ciphertext bytes: `SHA-256(ciphertext)`.
    pub fn from_ciphertext(ciphertext: &[u8]) -> Self {
        let hash = Sha256::digest(ciphertext);
        Self(hash.into())
    }

    /// Access the raw 32-byte representation.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Encode as lowercase hex string (64 characters).
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    /// Parse from a hex string (must be exactly 64 hex characters).
    pub fn from_hex(s: &str) -> Result<Self, GridError> {
        let bytes = hex::decode(s).map_err(|e| GridError::Decode(e.to_string()))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| GridError::Decode("Cid hex must decode to exactly 32 bytes".into()))?;
        Ok(Self(arr))
    }
}

impl From<[u8; 32]> for Cid {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl fmt::Debug for Cid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Cid({})", self.to_hex())
    }
}

impl fmt::Display for Cid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl ConstantTimeEq for Cid {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

/// Constant time, so checking a received hash against a computed one leaks
/// nothing about where they differ.
impl PartialEq for Cid {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for Cid {}

impl std::hash::Hash for Cid {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}
