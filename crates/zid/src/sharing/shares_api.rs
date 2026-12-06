//! High-level threshold API: generate identities, sign, and derive machine keys
//! using Shamir shares.
//!
//! The NeuralKey is only reconstructed for the duration of a single call and
//! every copy of the secret is zeroized before returning.

use rand_core::{CryptoRng, RngCore};

use crate::error::CryptoError;
use crate::keys::capabilities::MachineKeyCapabilities;
use crate::keys::identity::IdentityVerifyingKey;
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
    /// `did:zid:` identifier of the verifying key.
    pub did: String,
}

/// Public identity info recovered from shares (no secret material).
#[derive(Debug)]
pub struct IdentityInfo {
    /// Public verifying key for the identity.
    pub verifying_key: IdentityVerifyingKey,
    /// `did:zid:` identifier of the verifying key.
    pub did: String,
}

/// Generate a new identity and split its root secret into `total` shares,
/// `threshold` of which are needed for recovery.
///
/// The NeuralKey is drawn from OS randomness (with entropy checks); `rng`
/// supplies the Shamir polynomial coefficients. The NeuralKey and its byte
/// copy are zeroized before returning.
pub fn generate_identity(
    threshold: usize,
    total: usize,
    identity_id: IdentityId,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<IdentityBundle, CryptoError> {
    let nk = NeuralKey::generate()?;
    let shares = {
        let secret = nk.to_bytes();
        shamir::split(&secret, total, threshold, rng)?
    };
    let verifying_key = derive_identity_signing_key(&nk, identity_id)?.verifying_key();
    drop(nk);
    let did = verifying_key.did();
    Ok(IdentityBundle {
        shares,
        threshold,
        verifying_key,
        did,
    })
}

/// Verify shares by reconstructing the root secret and deriving the identity.
/// Returns the public identity info.
pub fn verify_shares(
    shares: &[ShamirShare],
    identity_id: IdentityId,
) -> Result<IdentityInfo, CryptoError> {
    with_neural_key(shares, |nk| {
        let verifying_key = derive_identity_signing_key(nk, identity_id)?.verifying_key();
        let did = verifying_key.did();
        Ok(IdentityInfo { verifying_key, did })
    })
}

/// Sign a message with the identity key, reconstructed ephemerally from shares.
pub fn sign_with_shares(
    shares: &[ShamirShare],
    identity_id: IdentityId,
    msg: &[u8],
) -> Result<Signature, CryptoError> {
    with_neural_key(shares, |nk| {
        derive_identity_signing_key(nk, identity_id)?.sign(msg)
    })
}

/// Derive a machine key pair from a root secret reconstructed ephemerally
/// from shares.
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

/// Reconstruct a NeuralKey from shares and run `f` with it. The recovered
/// bytes and the NeuralKey are zeroized on drop.
fn with_neural_key<T>(
    shares: &[ShamirShare],
    f: impl FnOnce(&NeuralKey) -> Result<T, CryptoError>,
) -> Result<T, CryptoError> {
    let secret = shamir::combine(shares)?;
    let nk = NeuralKey::from_bytes(*secret);
    drop(secret);
    f(&nk)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: IdentityId = IdentityId::new([4u8; 16]);

    #[test]
    fn generate_then_verify_and_sign() {
        let bundle = generate_identity(2, 3, ID, &mut rand::thread_rng()).unwrap();
        assert_eq!(bundle.shares.len(), 3);
        assert_eq!(bundle.did, bundle.verifying_key.did());
        let info = verify_shares(&bundle.shares[1..], ID).unwrap();
        assert_eq!(info.verifying_key, bundle.verifying_key);
        assert_eq!(info.did, bundle.did);
        let sig = sign_with_shares(&bundle.shares[..2], ID, b"hello").unwrap();
        assert!(bundle.verifying_key.verify(b"hello", &sig).is_ok());
    }

    #[test]
    fn generate_rejects_bad_threshold() {
        assert!(generate_identity(4, 3, ID, &mut rand::thread_rng()).is_err());
        assert!(generate_identity(0, 3, ID, &mut rand::thread_rng()).is_err());
    }

    #[test]
    fn empty_shares_rejected() {
        assert!(verify_shares(&[], ID).is_err());
        assert!(sign_with_shares(&[], ID, b"m").is_err());
    }
}
