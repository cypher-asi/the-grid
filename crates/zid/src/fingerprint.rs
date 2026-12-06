//! Key fingerprints and `did:zid:` identifiers.
//!
//! A fingerprint is `SHA3-256("zid:fingerprint:v2" || alg_id || verifying_key)`,
//! where `verifying_key` is the encoded ML-DSA-87 verifying key. A DID is
//! `did:zid:` followed by the base58 encoding of the 32 fingerprint bytes.

use sha3::{Digest, Sha3_256};
use subtle::ConstantTimeEq;

use crate::error::CryptoError;
use crate::ops::signing::SignatureAlgorithm;

/// Prefix of every zid DID.
pub const DID_PREFIX: &str = "did:zid:";

/// Domain separation label for fingerprints.
const FINGERPRINT_LABEL: &[u8] = b"zid:fingerprint:v2";

/// A 32-byte fingerprint of a verifying key. Compared in constant time.
#[derive(Clone, Copy, Eq)]
pub struct Fingerprint([u8; 32]);

impl Fingerprint {
    /// Fingerprint an encoded verifying key of the given algorithm.
    pub(crate) fn compute(alg: SignatureAlgorithm, verifying_key: &[u8]) -> Self {
        let mut h = Sha3_256::new();
        h.update(FINGERPRINT_LABEL);
        h.update([alg.id()]);
        h.update(verifying_key);
        Self(h.finalize().into())
    }

    /// Wrap raw fingerprint bytes.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Access the raw fingerprint bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Encode as a `did:zid:` string.
    pub fn to_did(&self) -> String {
        format!("{DID_PREFIX}{}", bs58::encode(&self.0).into_string())
    }

    /// Parse a `did:zid:` string strictly.
    ///
    /// The suffix must decode to exactly 32 bytes and re-encode to the same
    /// string, so every fingerprint has exactly one accepted DID.
    pub fn from_did(did: &str) -> Result<Self, CryptoError> {
        let encoded = did
            .strip_prefix(DID_PREFIX)
            .ok_or_else(|| CryptoError::InvalidDid(format!("must start with '{DID_PREFIX}'")))?;
        let decoded = bs58::decode(encoded)
            .into_vec()
            .map_err(|e| CryptoError::InvalidDid(format!("base58 decode failed: {e}")))?;
        let bytes: [u8; 32] = decoded.as_slice().try_into().map_err(|_| {
            CryptoError::InvalidDid(format!("expected 32 bytes, got {}", decoded.len()))
        })?;
        let fp = Self(bytes);
        if fp.to_did() != did {
            return Err(CryptoError::InvalidDid("non-canonical encoding".into()));
        }
        Ok(fp)
    }

    /// Check that `did` is the DID of this fingerprint.
    pub fn matches_did(&self, did: &str) -> Result<(), CryptoError> {
        let other = Self::from_did(did)?;
        if *self == other {
            Ok(())
        } else {
            Err(CryptoError::FingerprintMismatch)
        }
    }
}

impl ConstantTimeEq for Fingerprint {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.0.ct_eq(&other.0)
    }
}

impl PartialEq for Fingerprint {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

// Hashes exactly the bytes that `PartialEq` compares, so `a == b` implies
// equal hashes.
impl core::hash::Hash for Fingerprint {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

impl From<[u8; 32]> for Fingerprint {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl core::fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("Fingerprint").field(&self.to_did()).finish()
    }
}

impl core::fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.to_did())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn did_round_trip() {
        let fp = Fingerprint::from_bytes([0x5A; 32]);
        let did = fp.to_did();
        assert!(did.starts_with(DID_PREFIX));
        assert_eq!(Fingerprint::from_did(&did).unwrap(), fp);
        assert!(fp.matches_did(&did).is_ok());
    }

    #[test]
    fn compute_binds_label_and_algorithm() {
        let a = Fingerprint::compute(SignatureAlgorithm::MlDsa87, b"key");
        let b = Fingerprint::compute(SignatureAlgorithm::MlDsa87, b"kez");
        assert_ne!(a, b);
        assert_eq!(a, Fingerprint::compute(SignatureAlgorithm::MlDsa87, b"key"));
    }

    #[test]
    fn from_did_rejects_bad_input() {
        assert!(Fingerprint::from_did("did:key:z6Mk").is_err());
        assert!(Fingerprint::from_did("did:zid:0OIl").is_err());
        let short = format!("{DID_PREFIX}{}", bs58::encode([1u8; 31]).into_string());
        assert!(Fingerprint::from_did(&short).is_err());
        // Leading zero bytes: an extra leading '1' adds a byte, so it is rejected.
        let fp = Fingerprint::from_bytes([0u8; 32]);
        let did = fp.to_did();
        let padded = did.replacen(DID_PREFIX, "did:zid:1", 1);
        assert!(Fingerprint::from_did(&padded).is_err());
    }

    #[test]
    fn matches_did_mismatch() {
        let a = Fingerprint::from_bytes([1; 32]);
        let b = Fingerprint::from_bytes([2; 32]);
        assert!(matches!(
            a.matches_did(&b.to_did()),
            Err(CryptoError::FingerprintMismatch)
        ));
    }
}
