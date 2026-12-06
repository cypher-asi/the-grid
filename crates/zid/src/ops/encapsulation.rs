//! ML-KEM-1024 key encapsulation.
//!
//! Wire layout of an [`EncapBundle`]: `alg_id (1) || ciphertext (1568)`.

use ml_kem::{Decapsulate, MlKem1024};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::CryptoError;
use crate::keys::machine::{MachineKeyPair, MachinePublicKey};

/// ML-KEM-1024 ciphertext length in bytes (FIPS 203).
pub const ML_KEM_1024_CIPHERTEXT_LEN: usize = 1_568;
/// ML-KEM-1024 encapsulation key length in bytes (FIPS 203).
pub const ML_KEM_1024_ENCAPSULATION_KEY_LEN: usize = 1_568;

/// Key encapsulation algorithm identifier carried in every bundle.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum KemAlgorithm {
    /// ML-KEM-1024 (FIPS 203).
    MlKem1024 = 1,
}

impl KemAlgorithm {
    /// The one-byte wire identifier.
    pub const fn id(self) -> u8 {
        self as u8
    }

    /// Look up an algorithm by its wire identifier.
    pub fn from_id(id: u8) -> Result<Self, CryptoError> {
        match id {
            1 => Ok(Self::MlKem1024),
            _ => Err(CryptoError::UnknownAlgorithm { kind: "kem", id }),
        }
    }

    /// Ciphertext length of this algorithm (without the tag byte).
    pub const fn ciphertext_len(self) -> usize {
        match self {
            Self::MlKem1024 => ML_KEM_1024_CIPHERTEXT_LEN,
        }
    }
}

/// A 32-byte shared secret from key encapsulation. Zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SharedSecret([u8; 32]);

impl SharedSecret {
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

/// Output of encapsulation: the algorithm and its ciphertext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncapBundle {
    alg: KemAlgorithm,
    ciphertext: Vec<u8>,
}

impl EncapBundle {
    /// Build a bundle, checking the ciphertext length for the algorithm.
    pub fn new(alg: KemAlgorithm, ciphertext: Vec<u8>) -> Result<Self, CryptoError> {
        if ciphertext.len() != alg.ciphertext_len() {
            return Err(CryptoError::InvalidLength {
                what: "KEM ciphertext",
                expected: alg.ciphertext_len(),
                got: ciphertext.len(),
            });
        }
        Ok(Self { alg, ciphertext })
    }

    /// The KEM algorithm.
    pub fn algorithm(&self) -> KemAlgorithm {
        self.alg
    }

    /// The raw ciphertext, without the algorithm tag.
    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }

    /// Encode as `alg_id || ciphertext`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + self.ciphertext.len());
        out.push(self.alg.id());
        out.extend_from_slice(&self.ciphertext);
        out
    }

    /// Decode `alg_id || ciphertext` strictly (known tag, exact length).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let (&tag, rest) = bytes.split_first().ok_or(CryptoError::InvalidLength {
            what: "encapsulation bundle",
            expected: 1 + ML_KEM_1024_CIPHERTEXT_LEN,
            got: 0,
        })?;
        let alg = KemAlgorithm::from_id(tag)?;
        if rest.len() != alg.ciphertext_len() {
            return Err(CryptoError::InvalidLength {
                what: "encapsulation bundle",
                expected: 1 + alg.ciphertext_len(),
                got: bytes.len(),
            });
        }
        Ok(Self {
            alg,
            ciphertext: rest.to_vec(),
        })
    }
}

fn shared_secret(key: &mut ml_kem::SharedKey) -> SharedSecret {
    let mut out = [0u8; 32];
    out.copy_from_slice(key.as_slice());
    key.zeroize();
    SharedSecret(out)
}

impl MachinePublicKey {
    /// Encapsulate a fresh shared secret to this key with OS randomness.
    pub fn encapsulate(&self) -> Result<(SharedSecret, EncapBundle), CryptoError> {
        let mut m = Zeroizing::new([0u8; 32]);
        getrandom::fill(m.as_mut())
            .map_err(|e| CryptoError::RandomnessUnavailable(e.to_string()))?;
        let mut m_arr = ml_kem::B32::from(*m);
        let (ct, mut key) = self.ml_kem.encapsulate_deterministic(&m_arr);
        m_arr.zeroize();
        let bundle = EncapBundle::new(KemAlgorithm::MlKem1024, ct.to_vec())?;
        Ok((shared_secret(&mut key), bundle))
    }
}

impl MachineKeyPair {
    /// Decapsulate a bundle addressed to this key pair.
    ///
    /// ML-KEM uses implicit rejection: a ciphertext made for another key
    /// yields an unrelated secret rather than an error.
    pub fn decapsulate(&self, bundle: &EncapBundle) -> Result<SharedSecret, CryptoError> {
        if bundle.alg != KemAlgorithm::MlKem1024 {
            return Err(CryptoError::UnknownAlgorithm {
                kind: "kem",
                id: bundle.alg.id(),
            });
        }
        let ct = ml_kem::Ciphertext::<MlKem1024>::try_from(bundle.ciphertext.as_slice()).map_err(
            |_| CryptoError::InvalidLength {
                what: "KEM ciphertext",
                expected: ML_KEM_1024_CIPHERTEXT_LEN,
                got: bundle.ciphertext.len(),
            },
        )?;
        let mut key = self.ml_kem_decap.decapsulate(&ct);
        Ok(shared_secret(&mut key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundle_round_trip_and_strictness() {
        let b = EncapBundle::new(KemAlgorithm::MlKem1024, vec![3u8; 1568]).unwrap();
        let bytes = b.to_bytes();
        assert_eq!(bytes.len(), 1569);
        assert_eq!(bytes[0], 1);
        assert_eq!(EncapBundle::from_bytes(&bytes).unwrap(), b);
        assert!(EncapBundle::from_bytes(&bytes[..1568]).is_err());
        assert!(EncapBundle::from_bytes(&[]).is_err());
        let mut bad = bytes.clone();
        bad[0] = 2;
        assert!(EncapBundle::from_bytes(&bad).is_err());
        assert!(EncapBundle::new(KemAlgorithm::MlKem1024, vec![0u8; 10]).is_err());
    }

    #[test]
    fn shared_secret_debug_is_redacted() {
        let s = SharedSecret([9u8; 32]);
        assert!(format!("{s:?}").contains("REDACTED"));
    }
}
