//! Identity signing and verifying keys (ML-DSA-87).

use ml_dsa::{ExpandedSigningKey, MlDsa87, VerifyingKey};
use zeroize::ZeroizeOnDrop;

use crate::error::CryptoError;
use crate::fingerprint::Fingerprint;
use crate::ops::signing::{
    decode_verifying_key, encode_verifying_key, ml_dsa_keypair_from_seed, ml_dsa_sign,
    ml_dsa_verify, Signature, SignatureAlgorithm,
};

/// Identity signing key (ML-DSA-87).
///
/// Derived from a NeuralKey via HKDF-SHA-512. The expanded secret key
/// zeroizes itself on drop.
pub struct IdentitySigningKey {
    signing: ExpandedSigningKey<MlDsa87>,
    verifying: VerifyingKey<MlDsa87>,
}

// The only secret field, `ExpandedSigningKey`, zeroizes itself on drop
// (ml-dsa `zeroize` feature).
impl ZeroizeOnDrop for IdentitySigningKey {}

impl IdentitySigningKey {
    /// Expand a 32-byte ML-DSA-87 seed (FIPS 204 `KeyGen_internal`).
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let (signing, verifying) = ml_dsa_keypair_from_seed(seed);
        Self { signing, verifying }
    }

    /// Produce a hedged ML-DSA-87 signature over `msg`.
    pub fn sign(&self, msg: &[u8]) -> Result<Signature, CryptoError> {
        ml_dsa_sign(&self.signing, msg)
    }

    /// The corresponding verifying key.
    pub fn verifying_key(&self) -> IdentityVerifyingKey {
        IdentityVerifyingKey {
            key: self.verifying.clone(),
        }
    }

    /// Fingerprint of the verifying key.
    pub fn fingerprint(&self) -> Fingerprint {
        fingerprint_of(&self.verifying)
    }

    /// `did:zid:` DID of the verifying key.
    pub fn did(&self) -> String {
        self.fingerprint().to_did()
    }
}

impl core::fmt::Debug for IdentitySigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IdentitySigningKey")
            .field("fingerprint", &self.fingerprint())
            .finish_non_exhaustive()
    }
}

/// Identity verifying key (ML-DSA-87).
///
/// Encoded as `[algorithm id] || FIPS 204 verifying key` (2 593 bytes).
#[derive(Clone)]
pub struct IdentityVerifyingKey {
    key: VerifyingKey<MlDsa87>,
}

impl IdentityVerifyingKey {
    /// Length of the encoding returned by [`to_bytes`](Self::to_bytes).
    pub const ENCODED_LEN: usize = 1 + SignatureAlgorithm::MlDsa87.verifying_key_len();

    /// Wrap a raw ML-DSA-87 verifying key (used for machine signing keys).
    pub(crate) fn from_ml_dsa(key: VerifyingKey<MlDsa87>) -> Self {
        Self { key }
    }

    /// Verify an ML-DSA-87 signature over `msg`.
    pub fn verify(&self, msg: &[u8], sig: &Signature) -> Result<(), CryptoError> {
        ml_dsa_verify(&self.key, msg, sig)
    }

    /// Fingerprint of this key.
    pub fn fingerprint(&self) -> Fingerprint {
        fingerprint_of(&self.key)
    }

    /// `did:zid:` DID of this key.
    pub fn did(&self) -> String {
        self.fingerprint().to_did()
    }

    /// Check, in constant time, that this key is the one `did` names.
    pub fn matches_did(&self, did: &str) -> Result<(), CryptoError> {
        self.fingerprint().matches_did(did)
    }

    /// Encode as `[algorithm id] || verifying key`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::ENCODED_LEN);
        out.push(SignatureAlgorithm::MlDsa87.id());
        out.extend_from_slice(&encode_verifying_key(&self.key));
        out
    }

    /// Decode strictly: known algorithm, exact length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let (&id, body) = bytes.split_first().ok_or(CryptoError::InvalidLength {
            what: "identity verifying key",
            expected: Self::ENCODED_LEN,
            got: 0,
        })?;
        match SignatureAlgorithm::from_id(id)? {
            SignatureAlgorithm::MlDsa87 => Ok(Self {
                key: decode_verifying_key(body)?,
            }),
        }
    }
}

impl PartialEq for IdentityVerifyingKey {
    fn eq(&self, other: &Self) -> bool {
        self.key.encode() == other.key.encode()
    }
}

impl Eq for IdentityVerifyingKey {}

impl core::fmt::Debug for IdentityVerifyingKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IdentityVerifyingKey")
            .field("fingerprint", &self.fingerprint())
            .finish()
    }
}

/// Fingerprint of an ML-DSA-87 verifying key.
pub(crate) fn fingerprint_of(key: &VerifyingKey<MlDsa87>) -> Fingerprint {
    Fingerprint::of_verifying_key(SignatureAlgorithm::MlDsa87, &encode_verifying_key(key))
}
