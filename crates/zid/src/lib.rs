//! Post-quantum identity keys for the grid.
//!
//! zid 0.3 is PQ-only: identity and machine keys sign with ML-DSA-87
//! (FIPS 204), machines receive shared secrets with ML-KEM-1024 (FIPS 203),
//! and every key is derived from a 32-byte [`NeuralKey`] with HKDF-SHA-512
//! under `zid:v2:` labels. Keys are named by `did:zid:` DIDs, the base58btc
//! encoding of a SHA3-256 [`Fingerprint`] of the ML-DSA-87 verifying key.
//!
//! Every encoding starts with an algorithm or version byte and decodes
//! strictly; secret material zeroizes on drop and is redacted from `Debug`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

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
pub use ops::derivation::{derive_identity_signing_key, derive_machine_keypair};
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

/// Test-only helpers for deterministic key derivation from raw seeds.
///
/// External crates enable via `zid = { ..., features = ["testkit"] }` in
/// `[dev-dependencies]`. The seed is used as the NeuralKey, so the keys are
/// exactly those [`derive_identity_signing_key`] and
/// [`derive_machine_keypair`] produce for it.
#[cfg(feature = "testkit")]
pub mod testkit {
    use crate::error::CryptoError;
    use crate::keys::capabilities::MachineKeyCapabilities;
    use crate::keys::identity::IdentitySigningKey;
    use crate::keys::machine::MachineKeyPair;
    use crate::keys::neural::NeuralKey;
    use crate::ops::derivation;
    use crate::types::{IdentityId, MachineId};

    /// Derive an identity signing key from a raw 32-byte seed (deterministic).
    pub fn derive_identity_signing_key_from_seed(
        seed: [u8; 32],
        identity_id: IdentityId,
    ) -> Result<IdentitySigningKey, CryptoError> {
        derivation::derive_identity_signing_key(&NeuralKey::from_bytes(seed), identity_id)
    }

    /// Derive a machine keypair from a raw 32-byte seed (deterministic).
    pub fn derive_machine_keypair_from_seed(
        seed: [u8; 32],
        identity_id: IdentityId,
        machine_id: MachineId,
        epoch: u64,
        capabilities: MachineKeyCapabilities,
    ) -> Result<MachineKeyPair, CryptoError> {
        derivation::derive_machine_keypair(
            &NeuralKey::from_bytes(seed),
            identity_id,
            machine_id,
            epoch,
            capabilities,
        )
    }
}
