//! Tagged ML-DSA-87 signatures and the signing/verification helpers.
//!
//! Every encoded signature is `[algorithm id] || signature bytes`; decoding
//! rejects unknown algorithms and wrong lengths. Signing is hedged (FIPS 204
//! randomized ML-DSA.Sign with an empty context), using OS randomness.

use ml_dsa::{EncodedVerifyingKey, ExpandedSigningKey, MlDsa87, VerifyingKey};
use zeroize::Zeroize;

use crate::error::CryptoError;

/// Signature algorithms known to this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SignatureAlgorithm {
    /// ML-DSA-87 (FIPS 204, security category 5).
    MlDsa87 = 1,
}

impl SignatureAlgorithm {
    /// The algorithm identifier byte used in every encoding.
    pub const fn id(self) -> u8 {
        self as u8
    }

    /// Parse an algorithm identifier byte.
    pub fn from_id(id: u8) -> Result<Self, CryptoError> {
        match id {
            1 => Ok(Self::MlDsa87),
            _ => Err(CryptoError::UnknownAlgorithm {
                kind: "signature algorithm",
                id,
            }),
        }
    }

    /// Length of a raw signature of this algorithm.
    pub const fn signature_len(self) -> usize {
        match self {
            Self::MlDsa87 => ML_DSA_87_SIGNATURE_LEN,
        }
    }

    /// Length of a raw verifying key of this algorithm.
    pub const fn verifying_key_len(self) -> usize {
        match self {
            Self::MlDsa87 => ML_DSA_87_VERIFYING_KEY_LEN,
        }
    }
}

/// ML-DSA-87 signature length (FIPS 204).
pub const ML_DSA_87_SIGNATURE_LEN: usize = 4_627;
/// ML-DSA-87 verifying key length (FIPS 204).
pub const ML_DSA_87_VERIFYING_KEY_LEN: usize = 2_592;

/// A signature tagged with its algorithm.
#[derive(Clone, PartialEq, Eq)]
pub struct Signature {
    algorithm: SignatureAlgorithm,
    bytes: Vec<u8>,
}

impl Signature {
    /// Length of an encoded ML-DSA-87 signature (tag byte included).
    pub const ML_DSA_87_ENCODED_LEN: usize = 1 + ML_DSA_87_SIGNATURE_LEN;

    /// The signature algorithm.
    pub fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }

    /// The raw signature bytes, without the algorithm tag.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Encode as `[algorithm id] || signature bytes`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + self.bytes.len());
        out.push(self.algorithm.id());
        out.extend_from_slice(&self.bytes);
        out
    }

    /// Decode strictly: the algorithm must be known and the length exact.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let (&id, body) = bytes.split_first().ok_or(CryptoError::InvalidLength {
            what: "signature",
            expected: Self::ML_DSA_87_ENCODED_LEN,
            got: 0,
        })?;
        let algorithm = SignatureAlgorithm::from_id(id)?;
        if body.len() != algorithm.signature_len() {
            return Err(CryptoError::InvalidLength {
                what: "signature",
                expected: 1 + algorithm.signature_len(),
                got: bytes.len(),
            });
        }
        Ok(Self {
            algorithm,
            bytes: body.to_vec(),
        })
    }
}

impl core::fmt::Debug for Signature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Signature")
            .field("algorithm", &self.algorithm)
            .field("len", &self.bytes.len())
            .finish()
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for Signature {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serde_bytes::Bytes::new(&self.to_bytes()).serialize(serializer)
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for Signature {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let buf = serde_bytes::ByteBuf::deserialize(deserializer)?;
        Signature::from_bytes(&buf).map_err(serde::de::Error::custom)
    }
}

/// Expand a 32-byte seed into an ML-DSA-87 signing key and its verifying key.
pub(crate) fn ml_dsa_keypair_from_seed(
    seed: &[u8; 32],
) -> (ExpandedSigningKey<MlDsa87>, VerifyingKey<MlDsa87>) {
    let mut seed_arr = ml_dsa::B32::from(*seed);
    let signing = ExpandedSigningKey::<MlDsa87>::from_seed(&seed_arr);
    seed_arr.zeroize();
    let verifying = signing.verifying_key();
    (signing, verifying)
}

/// Hedged ML-DSA-87 signature over `msg` with an empty context.
pub(crate) fn ml_dsa_sign(
    key: &ExpandedSigningKey<MlDsa87>,
    msg: &[u8],
) -> Result<Signature, CryptoError> {
    let sig = key
        .sign_randomized(msg, &[], &mut getrandom::SysRng)
        .map_err(|_| CryptoError::SigningFailed)?;
    Ok(Signature {
        algorithm: SignatureAlgorithm::MlDsa87,
        bytes: sig.encode().to_vec(),
    })
}

/// Verify an ML-DSA-87 signature over `msg` with an empty context.
pub(crate) fn ml_dsa_verify(
    key: &VerifyingKey<MlDsa87>,
    msg: &[u8],
    sig: &Signature,
) -> Result<(), CryptoError> {
    if sig.algorithm != SignatureAlgorithm::MlDsa87 {
        return Err(CryptoError::SignatureVerifyFailed);
    }
    let parsed = ml_dsa::Signature::<MlDsa87>::try_from(sig.bytes.as_slice())
        .map_err(|_| CryptoError::SignatureVerifyFailed)?;
    ml_dsa::signature::Verifier::verify(key, msg, &parsed)
        .map_err(|_| CryptoError::SignatureVerifyFailed)
}

/// Raw FIPS 204 encoding of an ML-DSA-87 verifying key.
pub(crate) fn encode_verifying_key(key: &VerifyingKey<MlDsa87>) -> Vec<u8> {
    key.encode().to_vec()
}

/// Decode a raw ML-DSA-87 verifying key (exact length).
pub(crate) fn decode_verifying_key(bytes: &[u8]) -> Result<VerifyingKey<MlDsa87>, CryptoError> {
    let enc = EncodedVerifyingKey::<MlDsa87>::try_from(bytes).map_err(|_| {
        CryptoError::InvalidLength {
            what: "ML-DSA-87 verifying key",
            expected: ML_DSA_87_VERIFYING_KEY_LEN,
            got: bytes.len(),
        }
    })?;
    Ok(VerifyingKey::decode(&enc))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy() -> Vec<u8> {
        let mut bytes = vec![0xBB; Signature::ML_DSA_87_ENCODED_LEN];
        bytes[0] = SignatureAlgorithm::MlDsa87.id();
        bytes
    }

    #[test]
    fn encoding_starts_with_algorithm_id() {
        let sig = Signature::from_bytes(&dummy()).unwrap();
        let bytes = sig.to_bytes();
        assert_eq!(bytes[0], 1);
        assert_eq!(bytes.len(), 1 + 4_627);
        assert_eq!(Signature::from_bytes(&bytes).unwrap(), sig);
    }

    #[test]
    fn unknown_algorithm_rejected() {
        for id in [0u8, 2, 0xFF] {
            let mut bytes = dummy();
            bytes[0] = id;
            assert!(matches!(
                Signature::from_bytes(&bytes),
                Err(CryptoError::UnknownAlgorithm { .. })
            ));
        }
    }

    #[test]
    fn wrong_lengths_rejected() {
        let good = dummy();
        for len in [0, 1, good.len() - 1, good.len() + 1] {
            let mut bytes = good.clone();
            bytes.resize(len, 0);
            assert!(Signature::from_bytes(&bytes).is_err(), "accepted len {len}");
        }
    }

    #[test]
    fn verifying_key_lengths_checked() {
        assert!(decode_verifying_key(&[0u8; ML_DSA_87_VERIFYING_KEY_LEN - 1]).is_err());
        assert!(decode_verifying_key(&[0u8; ML_DSA_87_VERIFYING_KEY_LEN + 1]).is_err());
    }
}
