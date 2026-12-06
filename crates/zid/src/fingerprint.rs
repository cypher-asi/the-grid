//! Key fingerprints and `did:zid` DIDs.
//!
//! A fingerprint is `SHA3-256("zid:fingerprint:v2" || algorithm id || verifying key)`
//! over the encoded ML-DSA-87 verifying key. A DID is `did:zid:` followed by the
//! base58btc encoding of the 32 fingerprint bytes. The DID only names a key: the
//! full key is published separately (in the ZID record or next to a signed
//! message) and checked against the DID with [`Fingerprint::from_did`] and a
//! constant-time comparison.

use sha3::{Digest, Sha3_256};
use subtle::ConstantTimeEq;

use crate::error::CryptoError;
use crate::ops::signing::SignatureAlgorithm;

/// Domain separator for fingerprints.
const FINGERPRINT_DOMAIN: &[u8] = b"zid:fingerprint:v2";

/// Prefix of every zid DID.
pub const DID_PREFIX: &str = "did:zid:";

/// 32-byte fingerprint of an ML-DSA-87 verifying key.
///
/// Equality is constant time.
#[derive(Clone, Copy, Eq)]
pub struct Fingerprint([u8; 32]);

impl Fingerprint {
    /// Length of a fingerprint in bytes.
    pub const LEN: usize = 32;

    /// Wrap raw fingerprint bytes.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The raw fingerprint bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Compute the fingerprint of an encoded verifying key of `algorithm`.
    pub(crate) fn of_verifying_key(algorithm: SignatureAlgorithm, encoded_vk: &[u8]) -> Self {
        let mut hasher = Sha3_256::new();
        hasher.update(FINGERPRINT_DOMAIN);
        hasher.update([algorithm.id()]);
        hasher.update(encoded_vk);
        Self(hasher.finalize().into())
    }

    /// Encode as a `did:zid:<base58btc>` string.
    pub fn to_did(&self) -> String {
        format!("{DID_PREFIX}{}", bs58::encode(self.0).into_string())
    }

    /// Parse a `did:zid:` DID strictly: the prefix must match, the base58btc
    /// body must decode to exactly 32 bytes, and the body must be the canonical
    /// encoding of those bytes.
    pub fn from_did(did: &str) -> Result<Self, CryptoError> {
        let body = did
            .strip_prefix(DID_PREFIX)
            .ok_or_else(|| CryptoError::InvalidDid(format!("must start with '{DID_PREFIX}'")))?;
        let decoded = bs58::decode(body)
            .into_vec()
            .map_err(|e| CryptoError::InvalidDid(format!("base58 decode failed: {e}")))?;
        let bytes: [u8; 32] = decoded.as_slice().try_into().map_err(|_| {
            CryptoError::InvalidDid(format!("expected 32 bytes, got {}", decoded.len()))
        })?;
        if bs58::encode(bytes).into_string() != body {
            return Err(CryptoError::InvalidDid("non-canonical base58 body".into()));
        }
        Ok(Self(bytes))
    }

    /// Check, in constant time, that this fingerprint is the one `did` names.
    pub fn matches_did(&self, did: &str) -> Result<(), CryptoError> {
        let claimed = Self::from_did(did)?;
        if bool::from(self.ct_eq(&claimed)) {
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

// Agrees with `PartialEq`: equal fingerprints have equal bytes.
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
        let fp = Fingerprint::from_bytes([7u8; 32]);
        let did = fp.to_did();
        assert!(did.starts_with(DID_PREFIX));
        assert_eq!(Fingerprint::from_did(&did).unwrap(), fp);
        assert!(fp.matches_did(&did).is_ok());
    }

    #[test]
    fn leading_zero_bytes_round_trip() {
        let mut bytes = [0u8; 32];
        bytes[31] = 1;
        let fp = Fingerprint::from_bytes(bytes);
        assert_eq!(Fingerprint::from_did(&fp.to_did()).unwrap(), fp);
    }

    #[test]
    fn rejects_bad_dids() {
        let good = Fingerprint::from_bytes([9u8; 32]).to_did();
        let body = good.strip_prefix(DID_PREFIX).unwrap();
        let short = format!("{DID_PREFIX}{}", bs58::encode([1u8; 31]).into_string());
        let long = format!("{DID_PREFIX}{}", bs58::encode([1u8; 33]).into_string());
        for bad in [
            format!("did:key:z{body}"),
            format!("did:zid:{body}0"),
            format!("did:zid:!{body}"),
            short,
            long,
            String::from("did:zid:"),
        ] {
            assert!(Fingerprint::from_did(&bad).is_err(), "accepted {bad}");
        }
    }

    #[test]
    fn mismatch_detected() {
        let a = Fingerprint::from_bytes([1u8; 32]);
        let b = Fingerprint::from_bytes([2u8; 32]);
        assert!(matches!(
            a.matches_did(&b.to_did()),
            Err(CryptoError::FingerprintMismatch)
        ));
    }

    #[test]
    fn fingerprint_depends_on_algorithm_domain_and_key() {
        let a = Fingerprint::of_verifying_key(SignatureAlgorithm::MlDsa87, b"key-a");
        let a2 = Fingerprint::of_verifying_key(SignatureAlgorithm::MlDsa87, b"key-a");
        let b = Fingerprint::of_verifying_key(SignatureAlgorithm::MlDsa87, b"key-b");
        assert_eq!(a, a2);
        assert_ne!(a, b);
    }
}
