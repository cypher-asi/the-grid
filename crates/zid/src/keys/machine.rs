//! Machine key pairs: ML-DSA-87 signing and ML-KEM-1024 encapsulation.
//!
//! A [`MachinePublicKey`] encodes canonically as
//! `version (1) || ML-DSA-87 vk (2592) || ML-KEM-1024 ek (1568) ||
//! capabilities (u32 LE) || epoch (u64 LE)`, 4 173 bytes in total. Decoding
//! is strict: exact length, known version, known capability bits and a valid
//! ML-KEM encapsulation key.

use ml_dsa::{ExpandedSigningKey, MlDsa87, VerifyingKey};
use ml_kem::{DecapsulationKey, EncapsulationKey, KeyExport, MlKem1024};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::CryptoError;
use crate::fingerprint::Fingerprint;
use crate::keys::capabilities::MachineKeyCapabilities;
use crate::keys::identity::{fingerprint_of, IdentityVerifyingKey};
use crate::ops::encapsulation::ML_KEM_1024_ENCAPSULATION_KEY_LEN;
use crate::ops::signing::{
    decode_verifying_key, encode_verifying_key, ml_dsa_keypair_from_seed, ml_dsa_sign,
    ml_dsa_verify, Signature, ML_DSA_87_VERIFYING_KEY_LEN,
};

/// Version byte of the [`MachinePublicKey`] encoding.
pub const MACHINE_PUBLIC_KEY_VERSION: u8 = 1;

/// Machine key pair: ML-DSA-87 for signing, ML-KEM-1024 for encapsulation.
///
/// Both secret keys zeroize themselves on drop.
pub struct MachineKeyPair {
    signing: ExpandedSigningKey<MlDsa87>,
    verifying: VerifyingKey<MlDsa87>,
    kem: DecapsulationKey<MlKem1024>,
    capabilities: MachineKeyCapabilities,
    epoch: u64,
}

// The secret fields, `ExpandedSigningKey` and `DecapsulationKey`, zeroize
// themselves on drop (ml-dsa and ml-kem `zeroize` features).
impl ZeroizeOnDrop for MachineKeyPair {}

impl MachineKeyPair {
    /// Build a key pair deterministically from a 32-byte ML-DSA-87 seed
    /// (FIPS 204 `ξ`) and a 64-byte ML-KEM-1024 seed (FIPS 203 `d || z`).
    pub fn from_seeds(
        sign_seed: &[u8; 32],
        kem_seed: &[u8; 64],
        capabilities: MachineKeyCapabilities,
        epoch: u64,
    ) -> Self {
        let (signing, verifying) = ml_dsa_keypair_from_seed(sign_seed);
        let mut seed = ml_kem::Seed::from(*kem_seed);
        let kem = DecapsulationKey::<MlKem1024>::from_seed(seed);
        seed.zeroize();
        Self {
            signing,
            verifying,
            kem,
            capabilities,
            epoch,
        }
    }

    /// Produce a hedged ML-DSA-87 signature over `msg`.
    pub fn sign(&self, msg: &[u8]) -> Result<Signature, CryptoError> {
        ml_dsa_sign(&self.signing, msg)
    }

    /// The public half of this key pair.
    pub fn public_key(&self) -> MachinePublicKey {
        MachinePublicKey {
            ml_dsa: self.verifying.clone(),
            ml_kem: self.kem.encapsulation_key().clone(),
            capabilities: self.capabilities,
            epoch: self.epoch,
        }
    }

    /// The capability flags granted to this machine.
    pub fn capabilities(&self) -> MachineKeyCapabilities {
        self.capabilities
    }

    /// The epoch (rotation counter) of this machine key set.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// The ML-KEM-1024 decapsulation key.
    pub(crate) fn decapsulation_key(&self) -> &DecapsulationKey<MlKem1024> {
        &self.kem
    }
}

impl core::fmt::Debug for MachineKeyPair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MachineKeyPair")
            .field("fingerprint", &fingerprint_of(&self.verifying))
            .field("capabilities", &self.capabilities)
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

/// Public half of a [`MachineKeyPair`].
#[derive(Clone)]
pub struct MachinePublicKey {
    ml_dsa: VerifyingKey<MlDsa87>,
    ml_kem: EncapsulationKey<MlKem1024>,
    capabilities: MachineKeyCapabilities,
    epoch: u64,
}

impl MachinePublicKey {
    /// Length of the encoding returned by [`to_bytes`](Self::to_bytes).
    pub const ENCODED_LEN: usize =
        1 + ML_DSA_87_VERIFYING_KEY_LEN + ML_KEM_1024_ENCAPSULATION_KEY_LEN + 4 + 8;

    /// Verify an ML-DSA-87 signature over `msg`.
    pub fn verify(&self, msg: &[u8], sig: &Signature) -> Result<(), CryptoError> {
        ml_dsa_verify(&self.ml_dsa, msg, sig)
    }

    /// Fingerprint of the ML-DSA-87 verifying key (same scheme as identity keys).
    pub fn fingerprint(&self) -> Fingerprint {
        fingerprint_of(&self.ml_dsa)
    }

    /// `did:zid:` DID of the ML-DSA-87 verifying key.
    pub fn did(&self) -> String {
        self.fingerprint().to_did()
    }

    /// The ML-DSA-87 verifying key in the [`IdentityVerifyingKey`] encoding,
    /// so signatures by this machine verify, and fingerprint, exactly like
    /// identity signatures.
    pub fn signing_key(&self) -> IdentityVerifyingKey {
        IdentityVerifyingKey::from_ml_dsa(self.ml_dsa.clone())
    }

    /// Raw FIPS 204 ML-DSA-87 verifying key (2 592 bytes).
    pub fn ml_dsa_bytes(&self) -> Vec<u8> {
        encode_verifying_key(&self.ml_dsa)
    }

    /// Raw FIPS 203 ML-KEM-1024 encapsulation key (1 568 bytes).
    pub fn ml_kem_bytes(&self) -> Vec<u8> {
        self.ml_kem.to_bytes().to_vec()
    }

    /// The capability flags granted to this machine.
    pub fn capabilities(&self) -> MachineKeyCapabilities {
        self.capabilities
    }

    /// The epoch (rotation counter) of this machine key set.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// The ML-KEM-1024 encapsulation key.
    pub(crate) fn encapsulation_key(&self) -> &EncapsulationKey<MlKem1024> {
        &self.ml_kem
    }

    /// Canonical encoding: `version || ML-DSA vk || ML-KEM ek ||
    /// capabilities (u32 LE) || epoch (u64 LE)`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::ENCODED_LEN);
        out.push(MACHINE_PUBLIC_KEY_VERSION);
        out.extend_from_slice(&self.ml_dsa_bytes());
        out.extend_from_slice(&self.ml_kem.to_bytes());
        out.extend_from_slice(&self.capabilities.bits().to_le_bytes());
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out
    }

    /// Decode strictly: exact length, known version, known capability bits
    /// and a valid ML-KEM-1024 encapsulation key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != Self::ENCODED_LEN {
            return Err(CryptoError::InvalidLength {
                what: "machine public key",
                expected: Self::ENCODED_LEN,
                got: bytes.len(),
            });
        }
        let mut rest = bytes;
        let [version] = take::<1>(&mut rest)?;
        if version != MACHINE_PUBLIC_KEY_VERSION {
            return Err(CryptoError::UnknownAlgorithm {
                kind: "machine public key version",
                id: version,
            });
        }
        let ml_dsa = decode_verifying_key(take_slice(&mut rest, ML_DSA_87_VERIFYING_KEY_LEN)?)?;
        let ml_kem =
            decode_encapsulation_key(take_slice(&mut rest, ML_KEM_1024_ENCAPSULATION_KEY_LEN)?)?;
        let capabilities = MachineKeyCapabilities::from_bits(u32::from_le_bytes(take(&mut rest)?))
            .ok_or(CryptoError::InvalidEncoding("machine capability bits"))?;
        let epoch = u64::from_le_bytes(take(&mut rest)?);
        Ok(Self {
            ml_dsa,
            ml_kem,
            capabilities,
            epoch,
        })
    }
}

impl PartialEq for MachinePublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.ml_dsa.encode() == other.ml_dsa.encode()
            && self.ml_kem == other.ml_kem
            && self.capabilities == other.capabilities
            && self.epoch == other.epoch
    }
}

impl Eq for MachinePublicKey {}

impl core::fmt::Debug for MachinePublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MachinePublicKey")
            .field("fingerprint", &self.fingerprint())
            .field("capabilities", &self.capabilities)
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

/// Decode and validate a raw ML-KEM-1024 encapsulation key.
fn decode_encapsulation_key(bytes: &[u8]) -> Result<EncapsulationKey<MlKem1024>, CryptoError> {
    let key = ml_kem::array::Array::try_from(bytes).map_err(|_| CryptoError::InvalidLength {
        what: "ML-KEM-1024 encapsulation key",
        expected: ML_KEM_1024_ENCAPSULATION_KEY_LEN,
        got: bytes.len(),
    })?;
    EncapsulationKey::<MlKem1024>::new(&key)
        .map_err(|_| CryptoError::InvalidEncoding("ML-KEM-1024 encapsulation key"))
}

/// Split `len` bytes off the front of `rest`.
fn take_slice<'a>(rest: &mut &'a [u8], len: usize) -> Result<&'a [u8], CryptoError> {
    let (head, tail) = rest
        .split_at_checked(len)
        .ok_or(CryptoError::InvalidEncoding("truncated machine public key"))?;
    *rest = tail;
    Ok(head)
}

/// Split exactly `N` bytes off the front of `rest` as an array.
fn take<const N: usize>(rest: &mut &[u8]) -> Result<[u8; N], CryptoError> {
    let head = take_slice(rest, N)?;
    head.try_into()
        .map_err(|_| CryptoError::InvalidEncoding("truncated machine public key"))
}

#[cfg(test)]
mod tests;
