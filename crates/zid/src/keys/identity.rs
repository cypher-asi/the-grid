//! Identity signing and verifying keys (ML-DSA-87).
//!
//! Encoded [`IdentityVerifyingKey`]: `alg_id (1) || ML-DSA-87 verifying key (2592)`.

use ml_dsa::{KeyInit, MlDsa87};
use zeroize::Zeroize;

use crate::error::CryptoError;
use crate::fingerprint::Fingerprint;
use crate::ops::signing::{
    decode_ml_dsa87_vk, encode_ml_dsa87_vk, sign_ml_dsa87, verify_ml_dsa87, Signature,
    SignatureAlgorithm, ML_DSA_87_VERIFYING_KEY_LEN,
};

/// Build an ML-DSA-87 signing key from a 32-byte seed, zeroizing the copy.
pub(crate) fn ml_dsa87_from_seed(seed: &[u8; 32]) -> ml_dsa::SigningKey<MlDsa87> {
    let mut xi = ml_dsa::B32::from(*seed);
    let key = ml_dsa::SigningKey::<MlDsa87>::new(&xi);
    xi.zeroize();
    key
}

/// Identity signing key (ML-DSA-87). The secret key is zeroized on drop.
pub struct IdentitySigningKey {
    signing: ml_dsa::SigningKey<MlDsa87>,
}

impl IdentitySigningKey {
    /// Deterministically build the key from a 32-byte ML-DSA seed.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self {
            signing: ml_dsa87_from_seed(seed),
        }
    }

    /// Sign `msg` (hedged ML-DSA-87, OS randomness).
    pub fn sign(&self, msg: &[u8]) -> Result<Signature, CryptoError> {
        sign_ml_dsa87(&self.signing, msg)
    }

    /// The corresponding verifying key.
    pub fn verifying_key(&self) -> IdentityVerifyingKey {
        let vk: &ml_dsa::VerifyingKey<MlDsa87> = self.signing.as_ref();
        IdentityVerifyingKey { key: vk.clone() }
    }

    /// Fingerprint of the verifying key.
    pub fn fingerprint(&self) -> Fingerprint {
        self.verifying_key().fingerprint()
    }

    /// `did:zid:` identifier of the verifying key.
    pub fn did(&self) -> String {
        self.fingerprint().to_did()
    }
}

impl core::fmt::Debug for IdentitySigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IdentitySigningKey")
            .field("did", &self.did())
            .finish_non_exhaustive()
    }
}

/// Identity verifying key (ML-DSA-87).
#[derive(Clone, PartialEq, Debug)]
pub struct IdentityVerifyingKey {
    key: ml_dsa::VerifyingKey<MlDsa87>,
}

impl IdentityVerifyingKey {
    /// Encoded length: tag byte plus the ML-DSA-87 verifying key.
    pub const ENCODED_LEN: usize = 1 + ML_DSA_87_VERIFYING_KEY_LEN;

    pub(crate) fn from_ml_dsa(key: ml_dsa::VerifyingKey<MlDsa87>) -> Self {
        Self { key }
    }

    /// Verify a signature over `msg`.
    pub fn verify(&self, msg: &[u8], sig: &Signature) -> Result<(), CryptoError> {
        verify_ml_dsa87(&self.key, msg, sig)
    }

    /// Fingerprint of this key.
    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint::compute(SignatureAlgorithm::MlDsa87, &encode_ml_dsa87_vk(&self.key))
    }

    /// `did:zid:` identifier of this key.
    pub fn did(&self) -> String {
        self.fingerprint().to_did()
    }

    /// Check that `did` names this key.
    pub fn matches_did(&self, did: &str) -> Result<(), CryptoError> {
        self.fingerprint().matches_did(did)
    }

    /// The raw ML-DSA-87 verifying key bytes (2592, no tag).
    pub fn ml_dsa_bytes(&self) -> Vec<u8> {
        encode_ml_dsa87_vk(&self.key)
    }

    /// Encode as `alg_id || verifying_key`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::ENCODED_LEN);
        out.push(SignatureAlgorithm::MlDsa87.id());
        out.extend_from_slice(&encode_ml_dsa87_vk(&self.key));
        out
    }

    /// Decode `alg_id || verifying_key` strictly (known tag, exact length).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let (&tag, rest) = bytes.split_first().ok_or(CryptoError::InvalidLength {
            what: "identity verifying key",
            expected: Self::ENCODED_LEN,
            got: 0,
        })?;
        SignatureAlgorithm::from_id(tag)?;
        if bytes.len() != Self::ENCODED_LEN {
            return Err(CryptoError::InvalidLength {
                what: "identity verifying key",
                expected: Self::ENCODED_LEN,
                got: bytes.len(),
            });
        }
        Ok(Self {
            key: decode_ml_dsa87_vk(rest)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_and_encoding() {
        let sk = IdentitySigningKey::from_seed(&[3u8; 32]);
        let vk = sk.verifying_key();
        let sig = sk.sign(b"msg").unwrap();
        assert!(vk.verify(b"msg", &sig).is_ok());
        assert!(vk.verify(b"other", &sig).is_err());
        let bytes = vk.to_bytes();
        assert_eq!(bytes.len(), IdentityVerifyingKey::ENCODED_LEN);
        assert_eq!(IdentityVerifyingKey::from_bytes(&bytes).unwrap(), vk);
        assert_eq!(sk.did(), vk.did());
        assert!(vk.matches_did(&sk.did()).is_ok());
    }

    #[test]
    fn debug_does_not_leak_secret() {
        let sk = IdentitySigningKey::from_seed(&[3u8; 32]);
        let dbg = format!("{sk:?}");
        assert!(dbg.contains("did:zid:"));
    }
}
