//! Tagged ML-DSA-87 signatures and the signing / verification helpers.
//!
//! Wire layout of a [`Signature`]: `alg_id (1) || signature (4627)`.

use ml_dsa::MlDsa87;

use crate::error::CryptoError;

/// ML-DSA-87 signature length in bytes (FIPS 204).
pub const ML_DSA_87_SIGNATURE_LEN: usize = 4_627;
/// ML-DSA-87 encoded verifying key length in bytes (FIPS 204).
pub const ML_DSA_87_VERIFYING_KEY_LEN: usize = 2_592;

/// Signature algorithm identifier carried in every encoded signature and key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SignatureAlgorithm {
    /// ML-DSA-87 (FIPS 204), hedged signing, empty context.
    MlDsa87 = 1,
}

impl SignatureAlgorithm {
    /// The one-byte wire identifier.
    pub const fn id(self) -> u8 {
        self as u8
    }

    /// Look up an algorithm by its wire identifier.
    pub fn from_id(id: u8) -> Result<Self, CryptoError> {
        match id {
            1 => Ok(Self::MlDsa87),
            _ => Err(CryptoError::UnknownAlgorithm {
                kind: "signature",
                id,
            }),
        }
    }

    /// Length of a signature of this algorithm (without the tag byte).
    pub const fn signature_len(self) -> usize {
        match self {
            Self::MlDsa87 => ML_DSA_87_SIGNATURE_LEN,
        }
    }

    /// Length of an encoded verifying key of this algorithm (without the tag byte).
    pub const fn verifying_key_len(self) -> usize {
        match self {
            Self::MlDsa87 => ML_DSA_87_VERIFYING_KEY_LEN,
        }
    }
}

/// An algorithm-tagged signature.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Signature {
    alg: SignatureAlgorithm,
    bytes: Vec<u8>,
}

impl Signature {
    /// The signature algorithm.
    pub fn algorithm(&self) -> SignatureAlgorithm {
        self.alg
    }

    /// The raw signature bytes, without the algorithm tag.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Encode as `alg_id || signature`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + self.bytes.len());
        out.push(self.alg.id());
        out.extend_from_slice(&self.bytes);
        out
    }

    /// Decode `alg_id || signature` strictly: known tag, exact length and a
    /// well-formed ML-DSA encoding.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let (&tag, rest) = bytes.split_first().ok_or(CryptoError::InvalidLength {
            what: "signature",
            expected: 1 + ML_DSA_87_SIGNATURE_LEN,
            got: 0,
        })?;
        let alg = SignatureAlgorithm::from_id(tag)?;
        if rest.len() != alg.signature_len() {
            return Err(CryptoError::InvalidLength {
                what: "signature",
                expected: 1 + alg.signature_len(),
                got: bytes.len(),
            });
        }
        decode_ml_dsa87(rest).ok_or(CryptoError::InvalidEncoding("ML-DSA-87 signature"))?;
        Ok(Self {
            alg,
            bytes: rest.to_vec(),
        })
    }
}

impl core::fmt::Debug for Signature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Signature")
            .field("alg", &self.alg)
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
        Self::from_bytes(&buf).map_err(serde::de::Error::custom)
    }
}

fn decode_ml_dsa87(bytes: &[u8]) -> Option<ml_dsa::Signature<MlDsa87>> {
    ml_dsa::Signature::<MlDsa87>::try_from(bytes).ok()
}

/// Hedged (randomized) ML-DSA-87 signing with OS randomness and an empty context.
pub(crate) fn sign_ml_dsa87(
    key: &ml_dsa::SigningKey<MlDsa87>,
    msg: &[u8],
) -> Result<Signature, CryptoError> {
    let mut rng = getrandom::SysRng;
    let sig = key
        .expanded_key()
        .sign_randomized(msg, &[], &mut rng)
        .map_err(|_| CryptoError::SigningFailed)?;
    Ok(Signature {
        alg: SignatureAlgorithm::MlDsa87,
        bytes: sig.encode().to_vec(),
    })
}

/// Verify an ML-DSA-87 signature (empty context).
pub(crate) fn verify_ml_dsa87(
    key: &ml_dsa::VerifyingKey<MlDsa87>,
    msg: &[u8],
    sig: &Signature,
) -> Result<(), CryptoError> {
    if sig.alg != SignatureAlgorithm::MlDsa87 {
        return Err(CryptoError::SignatureVerifyFailed);
    }
    let decoded = decode_ml_dsa87(&sig.bytes).ok_or(CryptoError::SignatureVerifyFailed)?;
    if key.verify_with_context(msg, &[], &decoded) {
        Ok(())
    } else {
        Err(CryptoError::SignatureVerifyFailed)
    }
}

/// Encode an ML-DSA-87 verifying key (2592 bytes, no tag).
pub(crate) fn encode_ml_dsa87_vk(key: &ml_dsa::VerifyingKey<MlDsa87>) -> Vec<u8> {
    key.encode().to_vec()
}

/// Decode an ML-DSA-87 verifying key (2592 bytes, no tag), checking that the
/// encoding is canonical.
pub(crate) fn decode_ml_dsa87_vk(
    bytes: &[u8],
) -> Result<ml_dsa::VerifyingKey<MlDsa87>, CryptoError> {
    let enc = ml_dsa::EncodedVerifyingKey::<MlDsa87>::try_from(bytes).map_err(|_| {
        CryptoError::InvalidLength {
            what: "ML-DSA-87 verifying key",
            expected: ML_DSA_87_VERIFYING_KEY_LEN,
            got: bytes.len(),
        }
    })?;
    let key = ml_dsa::VerifyingKey::<MlDsa87>::decode(&enc);
    if key.encode().as_slice() != bytes {
        return Err(CryptoError::InvalidEncoding("ML-DSA-87 verifying key"));
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn algorithm_ids() {
        assert_eq!(SignatureAlgorithm::MlDsa87.id(), 1);
        assert_eq!(
            SignatureAlgorithm::from_id(1).unwrap(),
            SignatureAlgorithm::MlDsa87
        );
        assert!(SignatureAlgorithm::from_id(0).is_err());
        assert!(SignatureAlgorithm::from_id(2).is_err());
    }

    #[test]
    fn from_bytes_rejects_empty_and_wrong_length() {
        assert!(Signature::from_bytes(&[]).is_err());
        let mut buf = vec![1u8; 1 + ML_DSA_87_SIGNATURE_LEN - 1];
        assert!(matches!(
            Signature::from_bytes(&buf),
            Err(CryptoError::InvalidLength { .. })
        ));
        buf.extend_from_slice(&[0, 0]);
        assert!(Signature::from_bytes(&buf).is_err());
    }

    #[test]
    fn from_bytes_rejects_unknown_tag() {
        let mut buf = vec![0u8; 1 + ML_DSA_87_SIGNATURE_LEN];
        buf[0] = 7;
        assert!(matches!(
            Signature::from_bytes(&buf),
            Err(CryptoError::UnknownAlgorithm { id: 7, .. })
        ));
    }
}
