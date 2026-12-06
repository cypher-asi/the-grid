//! Post-quantum-only identity keys.
//!
//! A 256-bit [`NeuralKey`] root secret deterministically derives (HKDF-SHA-512)
//! an ML-DSA-87 [`IdentitySigningKey`] per [`IdentityId`] and an ML-DSA-87 +
//! ML-KEM-1024 [`MachineKeyPair`] per machine and epoch. Every encoded
//! signature, key and encapsulation bundle carries an algorithm tag or
//! version byte and is decoded strictly. Keys are named by `did:zid:` DIDs
//! built from a SHA3-256 [`Fingerprint`].
//!
//! With the `shamir` feature (default) the root secret can be split into
//! threshold shares and used ephemerally to sign or derive machine keys.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod error;
pub mod fingerprint;
pub mod keys;
pub(crate) mod ops;
#[cfg(feature = "shamir")]
pub(crate) mod sharing;
pub mod types;

pub use error::CryptoError;
pub use fingerprint::{Fingerprint, DID_PREFIX};
pub use keys::capabilities::MachineKeyCapabilities;
pub use keys::identity::{IdentitySigningKey, IdentityVerifyingKey};
pub use keys::machine::{MachineKeyPair, MachinePublicKey, MACHINE_PUBLIC_KEY_VERSION};
pub use keys::neural::NeuralKey;
pub use ops::encapsulation::{
    EncapBundle, KemAlgorithm, SharedSecret, ML_KEM_1024_CIPHERTEXT_LEN,
    ML_KEM_1024_ENCAPSULATION_KEY_LEN,
};
pub use ops::signing::{
    Signature, SignatureAlgorithm, ML_DSA_87_SIGNATURE_LEN, ML_DSA_87_VERIFYING_KEY_LEN,
};
#[cfg(feature = "shamir")]
pub use sharing::shamir::{combine as shamir_combine, split as shamir_split, ShamirShare};
#[cfg(feature = "shamir")]
pub use sharing::shares_api::{
    derive_machine_keypair_from_shares, generate_identity, sign_with_shares, verify_shares,
    IdentityBundle, IdentityInfo,
};
pub use types::{IdentityId, MachineId};

/// Derive an [`IdentitySigningKey`] (ML-DSA-87) from a NeuralKey and identity ID.
pub fn derive_identity_signing_key(
    nk: &NeuralKey,
    identity_id: IdentityId,
) -> Result<IdentitySigningKey, CryptoError> {
    ops::derivation::derive_identity_signing_key(nk, identity_id)
}

/// Derive a [`MachineKeyPair`] (ML-DSA-87 + ML-KEM-1024) from a NeuralKey,
/// identity/machine IDs, epoch and capabilities.
pub fn derive_machine_keypair(
    nk: &NeuralKey,
    identity_id: IdentityId,
    machine_id: MachineId,
    epoch: u64,
    capabilities: MachineKeyCapabilities,
) -> Result<MachineKeyPair, CryptoError> {
    ops::derivation::derive_machine_keypair(nk, identity_id, machine_id, epoch, capabilities)
}

/// Test-only helpers for deterministic key derivation from raw seeds.
///
/// External crates enable via `zid = { ..., features = ["testkit"] }` in
/// `[dev-dependencies]`. Never enable in a shipped build.
#[cfg(feature = "testkit")]
pub mod testkit {
    use crate::error::CryptoError;
    use crate::keys::capabilities::MachineKeyCapabilities;
    use crate::keys::identity::IdentitySigningKey;
    use crate::keys::machine::MachineKeyPair;
    use crate::keys::neural::NeuralKey;
    use crate::types::{IdentityId, MachineId};

    /// Derive an identity signing key from a raw 32-byte seed (deterministic).
    pub fn derive_identity_signing_key_from_seed(
        seed: [u8; 32],
        identity_id: IdentityId,
    ) -> Result<IdentitySigningKey, CryptoError> {
        let nk = NeuralKey::from_bytes(seed);
        crate::ops::derivation::derive_identity_signing_key(&nk, identity_id)
    }

    /// Derive a machine key pair from a raw 32-byte seed (deterministic).
    pub fn derive_machine_keypair_from_seed(
        seed: [u8; 32],
        identity_id: IdentityId,
        machine_id: MachineId,
        epoch: u64,
        capabilities: MachineKeyCapabilities,
    ) -> Result<MachineKeyPair, CryptoError> {
        let nk = NeuralKey::from_bytes(seed);
        crate::ops::derivation::derive_machine_keypair(
            &nk,
            identity_id,
            machine_id,
            epoch,
            capabilities,
        )
    }
}
