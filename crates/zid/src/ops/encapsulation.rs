//! ML-KEM-1024 key encapsulation.
//!
//! The sender encapsulates to a recipient's [`MachinePublicKey`] with fresh
//! OS randomness; the recipient decapsulates with its [`MachineKeyPair`]. No
//! sender key takes part: authenticate the sender separately (for example
//! with an ML-DSA-87 signature over the bundle).

use ml_kem::array::Array;
use ml_kem::{Ciphertext, Decapsulate, DecapsulationKey, EncapsulationKey, MlKem1024};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::CryptoError;
use crate::keys::machine::{MachineKeyPair, MachinePublicKey};

/// ML-KEM-1024 ciphertext length in bytes (FIPS 203).
pub const ML_KEM_1024_CIPHERTEXT_LEN: usize = 1_568;
/// ML-KEM-1024 encapsulation key length in bytes (FIPS 203).
pub const ML_KEM_1024_ENCAPSULATION_KEY_LEN: usize = 1_568;

/// Key encapsulation algorithms known to this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum KemAlgorithm {
    /// ML-KEM-1024 (FIPS 203, security category 5).
    MlKem1024 = 1,
}

impl KemAlgorithm {
    /// The algorithm identifier byte used in every encoding.
    pub const fn id(self) -> u8 {
        self as u8
    }

    /// Parse an algorithm identifier byte.
    pub fn from_id(id: u8) -> Result<Self, CryptoError> {
        match id {
            1 => Ok(Self::MlKem1024),
            _ => Err(CryptoError::UnknownAlgorithm {
                kind: "KEM algorithm",
                id,
            }),
        }
    }

    /// Ciphertext length of this algorithm.
    pub const fn ciphertext_len(self) -> usize {
        match self {
            Self::MlKem1024 => ML_KEM_1024_CIPHERTEXT_LEN,
        }
    }
}

/// 32-byte shared secret from ML-KEM-1024. Zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SharedSecret([u8; 32]);

impl SharedSecret {
    #[cfg(test)]
    fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Move an ML-KEM shared key into a zeroizing wrapper.
    fn from_kem_key(mut key: ml_kem::SharedKey) -> Self {
        let mut out = Self([0u8; 32]);
        out.0.copy_from_slice(&key);
        key.zeroize();
        out
    }

    /// Access the 32-byte shared secret.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl core::fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("SharedSecret").field(&"[REDACTED]").finish()
    }
}

/// Encapsulation output: the algorithm and its ciphertext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncapBundle {
    algorithm: KemAlgorithm,
    ciphertext: Vec<u8>,
}

impl EncapBundle {
    /// Length of an encoded ML-KEM-1024 bundle (tag byte included).
    pub const ML_KEM_1024_ENCODED_LEN: usize = 1 + ML_KEM_1024_CIPHERTEXT_LEN;

    /// Build a bundle from an algorithm and a raw ciphertext (exact length).
    pub fn new(algorithm: KemAlgorithm, ciphertext: Vec<u8>) -> Result<Self, CryptoError> {
        if ciphertext.len() != algorithm.ciphertext_len() {
            return Err(CryptoError::InvalidLength {
                what: "KEM ciphertext",
                expected: algorithm.ciphertext_len(),
                got: ciphertext.len(),
            });
        }
        Ok(Self {
            algorithm,
            ciphertext,
        })
    }

    /// The KEM algorithm.
    pub fn algorithm(&self) -> KemAlgorithm {
        self.algorithm
    }

    /// The raw KEM ciphertext, without the algorithm tag.
    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }

    /// Encode as `[algorithm id] || ciphertext`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + self.ciphertext.len());
        out.push(self.algorithm.id());
        out.extend_from_slice(&self.ciphertext);
        out
    }

    /// Decode strictly: the algorithm must be known and the length exact.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let (&id, body) = bytes.split_first().ok_or(CryptoError::InvalidLength {
            what: "KEM bundle",
            expected: Self::ML_KEM_1024_ENCODED_LEN,
            got: 0,
        })?;
        Self::new(KemAlgorithm::from_id(id)?, body.to_vec())
    }
}

/// Encapsulate a fresh shared secret to `ek`.
pub(crate) fn encapsulate(
    ek: &EncapsulationKey<MlKem1024>,
) -> Result<(SharedSecret, EncapBundle), CryptoError> {
    let mut m = ml_kem::B32::default();
    getrandom::fill(&mut m).map_err(|e| CryptoError::RandomnessUnavailable(e.to_string()))?;
    let (ct, key) = ek.encapsulate_deterministic(&m);
    m.zeroize();
    let secret = SharedSecret::from_kem_key(key);
    let bundle = EncapBundle::new(KemAlgorithm::MlKem1024, ct.to_vec())?;
    Ok((secret, bundle))
}

/// Decapsulate `bundle` with `dk`.
///
/// ML-KEM decapsulation uses implicit rejection: a ciphertext for another
/// key yields an unrelated secret instead of an error, so callers must
/// authenticate what they derive from it (AEAD tag, signature).
pub(crate) fn decapsulate(
    dk: &DecapsulationKey<MlKem1024>,
    bundle: &EncapBundle,
) -> Result<SharedSecret, CryptoError> {
    if bundle.algorithm != KemAlgorithm::MlKem1024 {
        return Err(CryptoError::UnknownAlgorithm {
            kind: "KEM algorithm",
            id: bundle.algorithm.id(),
        });
    }
    let ct: Ciphertext<MlKem1024> =
        Array::try_from(bundle.ciphertext.as_slice()).map_err(|_| CryptoError::InvalidLength {
            what: "KEM ciphertext",
            expected: ML_KEM_1024_CIPHERTEXT_LEN,
            got: bundle.ciphertext.len(),
        })?;
    Ok(SharedSecret::from_kem_key(dk.decapsulate(&ct)))
}

impl MachinePublicKey {
    /// Encapsulate a fresh shared secret to this machine (ML-KEM-1024, OS RNG).
    pub fn encapsulate(&self) -> Result<(SharedSecret, EncapBundle), CryptoError> {
        encapsulate(self.encapsulation_key())
    }
}

impl MachineKeyPair {
    /// Decapsulate a bundle addressed to this machine.
    pub fn decapsulate(&self, bundle: &EncapBundle) -> Result<SharedSecret, CryptoError> {
        decapsulate(self.decapsulation_key(), bundle)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundle_strict_decoding() {
        let mut good = vec![0u8; EncapBundle::ML_KEM_1024_ENCODED_LEN];
        good[0] = KemAlgorithm::MlKem1024.id();
        let bundle = EncapBundle::from_bytes(&good).unwrap();
        assert_eq!(bundle.to_bytes(), good);

        let mut wrong_alg = good.clone();
        wrong_alg[0] = 2;
        assert!(matches!(
            EncapBundle::from_bytes(&wrong_alg),
            Err(CryptoError::UnknownAlgorithm { .. })
        ));
        for len in [0, 1, good.len() - 1, good.len() + 1] {
            let mut bytes = good.clone();
            bytes.resize(len, 0);
            assert!(
                EncapBundle::from_bytes(&bytes).is_err(),
                "accepted len {len}"
            );
        }
    }

    #[test]
    fn shared_secret_debug_redacts() {
        let s = SharedSecret::new([0x42; 32]);
        assert_eq!(format!("{s:?}"), "SharedSecret(\"[REDACTED]\")");
    }
}
