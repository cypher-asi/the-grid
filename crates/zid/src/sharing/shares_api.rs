//! High-level threshold API: generate identities, sign, and derive machine keys
//! using Shamir shares.
//!
//! Every function that needs the NeuralKey rebuilds it from the shares, uses
//! it, and drops it again; the NeuralKey and the combined secret zeroize on
//! drop.

use rand_core::{CryptoRng, RngCore};

use crate::error::CryptoError;
use crate::keys::capabilities::MachineKeyCapabilities;
use crate::keys::identity::{IdentitySigningKey, IdentityVerifyingKey};
use crate::keys::machine::MachineKeyPair;
use crate::keys::neural::NeuralKey;
use crate::ops::derivation::{derive_identity_signing_key, derive_machine_keypair};
use crate::ops::signing::Signature;
use crate::sharing::shamir::{self, ShamirShare};
use crate::types::{IdentityId, MachineId};

/// Everything returned after generating a new identity.
#[derive(Debug)]
pub struct IdentityBundle {
    /// Shamir shares of the root secret.
    pub shares: Vec<ShamirShare>,
    /// Number of shares required for recovery.
    pub threshold: usize,
    /// Public verifying key for the identity.
    pub verifying_key: IdentityVerifyingKey,
    /// `did:zid:` fingerprint DID of the verifying key.
    pub did: String,
}

/// Public identity info recovered from shares (no secret material).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityInfo {
    /// Public verifying key for the identity.
    pub verifying_key: IdentityVerifyingKey,
    /// `did:zid:` fingerprint DID of the verifying key.
    pub did: String,
}

impl IdentityInfo {
    fn of(isk: &IdentitySigningKey) -> Self {
        Self {
            verifying_key: isk.verifying_key(),
            did: isk.did(),
        }
    }
}

/// Generate a new identity. Returns shares + public identity info.
/// The NeuralKey is created, split, and zeroized when this returns.
pub fn generate_identity(
    threshold: usize,
    total: usize,
    identity_id: IdentityId,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<IdentityBundle, CryptoError> {
    let nk = NeuralKey::generate(rng);
    let shares = shamir::split(&nk.to_bytes(), total, threshold, rng)?;
    let info = IdentityInfo::of(&derive_identity_signing_key(&nk, identity_id)?);
    Ok(IdentityBundle {
        shares,
        threshold,
        verifying_key: info.verifying_key,
        did: info.did,
    })
}

/// Verify shares are valid by reconstructing and checking. Returns public identity info.
pub fn verify_shares(
    shares: &[ShamirShare],
    identity_id: IdentityId,
) -> Result<IdentityInfo, CryptoError> {
    with_neural_key(shares, |nk| {
        Ok(IdentityInfo::of(&derive_identity_signing_key(
            nk,
            identity_id,
        )?))
    })
}

/// Sign a message with the identity key rebuilt from threshold shares.
pub fn sign_with_shares(
    shares: &[ShamirShare],
    identity_id: IdentityId,
    msg: &[u8],
) -> Result<Signature, CryptoError> {
    with_neural_key(shares, |nk| {
        derive_identity_signing_key(nk, identity_id)?.sign(msg)
    })
}

/// Derive a machine keypair from the NeuralKey rebuilt from threshold shares.
pub fn derive_machine_keypair_from_shares(
    shares: &[ShamirShare],
    identity_id: IdentityId,
    machine_id: MachineId,
    epoch: u64,
    capabilities: MachineKeyCapabilities,
) -> Result<MachineKeyPair, CryptoError> {
    with_neural_key(shares, |nk| {
        derive_machine_keypair(nk, identity_id, machine_id, epoch, capabilities)
    })
}

/// Reconstruct a NeuralKey from shares and run `f` with it. Both the combined
/// secret and the NeuralKey are zeroized when this returns.
fn with_neural_key<T>(
    shares: &[ShamirShare],
    f: impl FnOnce(&NeuralKey) -> Result<T, CryptoError>,
) -> Result<T, CryptoError> {
    let secret = shamir::combine(shares)?;
    let nk = NeuralKey::from_bytes(*secret);
    f(&nk)
}
