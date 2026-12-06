//! Machine key pairs: ML-DSA-87 signing and ML-KEM-1024 encapsulation.
//!
//! Encoded [`MachinePublicKey`] (4173 bytes):
//! `version (1) || ML-DSA-87 vk (2592) || ML-KEM-1024 ek (1568) || caps (u32 LE) || epoch (u64 LE)`.

use ml_dsa::MlDsa87;
use ml_kem::{KeyExport, MlKem1024};
use zeroize::Zeroize;

use crate::error::CryptoError;
use crate::fingerprint::Fingerprint;
use crate::keys::capabilities::MachineKeyCapabilities;
use crate::keys::identity::{ml_dsa87_from_seed, IdentityVerifyingKey};
use crate::ops::encapsulation::ML_KEM_1024_ENCAPSULATION_KEY_LEN;
use crate::ops::signing::{
    decode_ml_dsa87_vk, encode_ml_dsa87_vk, sign_ml_dsa87, verify_ml_dsa87, Signature,
    ML_DSA_87_VERIFYING_KEY_LEN,
};

/// Version byte of the [`MachinePublicKey`] encoding.
pub const MACHINE_PUBLIC_KEY_VERSION: u8 = 1;

type KemDecapKey = ml_kem::DecapsulationKey<MlKem1024>;
type KemEncapKey = ml_kem::EncapsulationKey<MlKem1024>;

/// Machine key pair: ML-DSA-87 signing key and ML-KEM-1024 decapsulation
/// key. Both secrets are zeroized on drop.
pub struct MachineKeyPair {
    pub(crate) ml_dsa: ml_dsa::SigningKey<MlDsa87>,
    pub(crate) ml_kem_decap: KemDecapKey,
    pub(crate) capabilities: MachineKeyCapabilities,
    pub(crate) epoch: u64,
}

impl MachineKeyPair {
    /// Deterministically build the key pair from a 32-byte ML-DSA seed and a
    /// 64-byte ML-KEM seed (`d || z`).
    pub fn from_seeds(
        sign_seed: &[u8; 32],
        kem_seed: &[u8; 64],
        capabilities: MachineKeyCapabilities,
        epoch: u64,
    ) -> Self {
        let mut seed = ml_kem::Seed::from(*kem_seed);
        let ml_kem_decap = KemDecapKey::from_seed(seed);
        seed.zeroize();
        Self {
            ml_dsa: ml_dsa87_from_seed(sign_seed),
            ml_kem_decap,
            capabilities,
            epoch,
        }
    }

    /// Sign `msg` (hedged ML-DSA-87, OS randomness).
    pub fn sign(&self, msg: &[u8]) -> Result<Signature, CryptoError> {
        sign_ml_dsa87(&self.ml_dsa, msg)
    }

    /// The corresponding public key.
    pub fn public_key(&self) -> MachinePublicKey {
        let vk: &ml_dsa::VerifyingKey<MlDsa87> = self.ml_dsa.as_ref();
        MachinePublicKey {
            ml_dsa: vk.clone(),
            ml_kem: self.ml_kem_decap.encapsulation_key().clone(),
            capabilities: self.capabilities,
            epoch: self.epoch,
        }
    }

    /// The capability flags granted to this machine.
    pub fn capabilities(&self) -> MachineKeyCapabilities {
        self.capabilities
    }

    /// The epoch (rotation counter) of this key set.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }
}

impl core::fmt::Debug for MachineKeyPair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MachineKeyPair")
            .field("capabilities", &self.capabilities)
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

/// Machine public key: ML-DSA-87 verifying key, ML-KEM-1024 encapsulation
/// key, capabilities and epoch.
#[derive(Clone, PartialEq, Debug)]
pub struct MachinePublicKey {
    pub(crate) ml_dsa: ml_dsa::VerifyingKey<MlDsa87>,
    pub(crate) ml_kem: KemEncapKey,
    pub(crate) capabilities: MachineKeyCapabilities,
    pub(crate) epoch: u64,
}

impl Eq for MachinePublicKey {}

const DSA_START: usize = 1;
const KEM_START: usize = DSA_START + ML_DSA_87_VERIFYING_KEY_LEN;
const CAPS_START: usize = KEM_START + ML_KEM_1024_ENCAPSULATION_KEY_LEN;
const EPOCH_START: usize = CAPS_START + 4;

impl MachinePublicKey {
    /// Encoded length in bytes.
    pub const ENCODED_LEN: usize = EPOCH_START + 8;

    /// Verify a signature over `msg` with the ML-DSA-87 key.
    pub fn verify(&self, msg: &[u8], sig: &Signature) -> Result<(), CryptoError> {
        verify_ml_dsa87(&self.ml_dsa, msg, sig)
    }

    /// Fingerprint of the ML-DSA-87 key (same function as identity keys).
    pub fn fingerprint(&self) -> Fingerprint {
        self.signing_key().fingerprint()
    }

    /// `did:zid:` identifier of the ML-DSA-87 key.
    pub fn did(&self) -> String {
        self.fingerprint().to_did()
    }

    /// The ML-DSA-87 key as an [`IdentityVerifyingKey`].
    pub fn signing_key(&self) -> IdentityVerifyingKey {
        IdentityVerifyingKey::from_ml_dsa(self.ml_dsa.clone())
    }

    /// ML-DSA-87 verifying key bytes (2592).
    pub fn ml_dsa_bytes(&self) -> Vec<u8> {
        encode_ml_dsa87_vk(&self.ml_dsa)
    }

    /// ML-KEM-1024 encapsulation key bytes (1568).
    pub fn ml_kem_bytes(&self) -> Vec<u8> {
        self.ml_kem.to_bytes().to_vec()
    }

    /// The capability flags granted to this machine.
    pub fn capabilities(&self) -> MachineKeyCapabilities {
        self.capabilities
    }

    /// The epoch (rotation counter) of this key set.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Encode as `version || ml_dsa_vk || ml_kem_ek || caps_le || epoch_le`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::ENCODED_LEN);
        out.push(MACHINE_PUBLIC_KEY_VERSION);
        out.extend_from_slice(&self.ml_dsa_bytes());
        out.extend_from_slice(&self.ml_kem_bytes());
        out.extend_from_slice(&self.capabilities.bits().to_le_bytes());
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out
    }

    /// Decode strictly: known version, exact length, canonical keys and no
    /// unknown capability bits.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let version = *bytes.first().ok_or(CryptoError::InvalidLength {
            what: "machine public key",
            expected: Self::ENCODED_LEN,
            got: 0,
        })?;
        if version != MACHINE_PUBLIC_KEY_VERSION {
            return Err(CryptoError::UnknownAlgorithm {
                kind: "machine public key version",
                id: version,
            });
        }
        if bytes.len() != Self::ENCODED_LEN {
            return Err(CryptoError::InvalidLength {
                what: "machine public key",
                expected: Self::ENCODED_LEN,
                got: bytes.len(),
            });
        }
        Ok(Self {
            ml_dsa: decode_ml_dsa87_vk(&bytes[DSA_START..KEM_START])?,
            ml_kem: decode_ml_kem1024_ek(&bytes[KEM_START..CAPS_START])?,
            capabilities: decode_caps(&bytes[CAPS_START..EPOCH_START])?,
            epoch: u64::from_le_bytes(fixed(&bytes[EPOCH_START..])?),
        })
    }
}

fn fixed<const N: usize>(bytes: &[u8]) -> Result<[u8; N], CryptoError> {
    bytes.try_into().map_err(|_| CryptoError::InvalidLength {
        what: "machine public key field",
        expected: N,
        got: bytes.len(),
    })
}

fn decode_caps(bytes: &[u8]) -> Result<MachineKeyCapabilities, CryptoError> {
    MachineKeyCapabilities::from_bits(u32::from_le_bytes(fixed(bytes)?)).ok_or(
        CryptoError::InvalidEncoding("unknown machine capability bits"),
    )
}

fn decode_ml_kem1024_ek(bytes: &[u8]) -> Result<KemEncapKey, CryptoError> {
    let arr =
        ml_kem::Key::<KemEncapKey>::try_from(bytes).map_err(|_| CryptoError::InvalidLength {
            what: "ML-KEM-1024 encapsulation key",
            expected: ML_KEM_1024_ENCAPSULATION_KEY_LEN,
            got: bytes.len(),
        })?;
    let ek = KemEncapKey::new(&arr)
        .map_err(|_| CryptoError::InvalidEncoding("ML-KEM-1024 encapsulation key"))?;
    if ek.to_bytes().as_slice() != bytes {
        return Err(CryptoError::InvalidEncoding(
            "ML-KEM-1024 encapsulation key",
        ));
    }
    Ok(ek)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keypair() -> MachineKeyPair {
        MachineKeyPair::from_seeds(&[1u8; 32], &[2u8; 64], MachineKeyCapabilities::SIGN, 7)
    }

    #[test]
    fn encoded_len_is_4173() {
        assert_eq!(MachinePublicKey::ENCODED_LEN, 4173);
        assert_eq!(keypair().public_key().to_bytes().len(), 4173);
    }

    #[test]
    fn public_key_round_trip() {
        let pk = keypair().public_key();
        let back = MachinePublicKey::from_bytes(&pk.to_bytes()).unwrap();
        assert_eq!(back, pk);
        assert_eq!(back.epoch(), 7);
        assert_eq!(back.capabilities(), MachineKeyCapabilities::SIGN);
        assert_eq!(pk.signing_key().fingerprint(), pk.fingerprint());
    }

    #[test]
    fn rejects_unknown_capability_bits() {
        let mut bytes = keypair().public_key().to_bytes();
        bytes[CAPS_START + 3] = 0x80;
        assert!(matches!(
            MachinePublicKey::from_bytes(&bytes),
            Err(CryptoError::InvalidEncoding(_))
        ));
    }

    #[test]
    fn debug_is_redacted() {
        let dbg = format!("{:?}", keypair());
        assert!(dbg.contains("MachineKeyPair"));
        assert!(!dbg.contains("ml_dsa"));
    }
}
