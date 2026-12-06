//! Operations on the identity root key (the zid `NeuralKey`).
//!
//! The vault stores the root key itself. Shamir shares exist only for
//! export (split on demand, never persisted) and for recovery (combined back
//! into the root key, which is then stored).
//!
//! The ML-DSA and ML-KEM key generation in zid uses large stack buffers, so
//! derivations run on a scoped thread with a big stack.

use std::sync::Arc;

use zid::{
    derive_identity_signing_key, derive_machine_keypair, shamir_combine, shamir_split, CryptoError,
    IdentityId, IdentityVerifyingKey, MachineId, MachineKeyCapabilities, NeuralKey, ShamirShare,
};

use crate::state::DerivedMachineKey;

/// Shares needed to recover the root key from an export.
pub(crate) const SHARE_THRESHOLD: usize = 3;
/// Shares produced by one export.
pub(crate) const SHARE_TOTAL: usize = 5;

const DERIVE_STACK_SIZE: usize = 8 * 1024 * 1024;

/// Public identity derived from a root key.
pub(crate) struct RootIdentity {
    pub verifying_key: IdentityVerifyingKey,
    pub did: String,
}

/// Generate a fresh root key from the OS RNG and check its entropy.
pub(crate) fn generate_root_key() -> Result<NeuralKey, String> {
    let root = NeuralKey::generate(&mut rand::rngs::OsRng);
    root.validate_entropy()
        .map_err(|e| format!("generated Neural Key failed the entropy check: {e}"))?;
    Ok(root)
}

/// Rebuild the root key from threshold shares (recovery).
pub(crate) fn root_key_from_shares(shares: &[ShamirShare]) -> Result<NeuralKey, String> {
    let secret = shamir_combine(shares).map_err(|e| format!("combine shares: {e}"))?;
    Ok(NeuralKey::from_bytes(*secret))
}

/// Split the root key into a fresh set of shares for export. Every call
/// gives an independent set; shares from different exports do not combine.
pub(crate) fn export_shares(root: &NeuralKey) -> Result<Vec<ShamirShare>, String> {
    shamir_split(
        &root.to_bytes(),
        SHARE_TOTAL,
        SHARE_THRESHOLD,
        &mut rand::rngs::OsRng,
    )
    .map_err(|e| format!("split Neural Key: {e}"))
}

/// Derive the identity verifying key and DID.
pub(crate) fn root_identity(
    root: &NeuralKey,
    identity_id: [u8; 16],
) -> Result<RootIdentity, String> {
    let isk = on_big_stack("neural-identity", || {
        derive_identity_signing_key(root, IdentityId::new(identity_id))
    })?;
    Ok(RootIdentity {
        verifying_key: isk.verifying_key(),
        did: isk.did(),
    })
}

/// What identifies one machine key under an identity.
#[derive(Debug, Clone, Copy)]
pub(crate) struct MachineKeySpec {
    pub identity_id: [u8; 16],
    pub machine_id: [u8; 16],
    pub epoch: u64,
    pub capabilities: MachineKeyCapabilities,
}

/// Derive the machine keypair named by `spec` from the root key.
pub(crate) fn derive_machine_key(
    root: &NeuralKey,
    spec: MachineKeySpec,
) -> Result<DerivedMachineKey, String> {
    let keypair = on_big_stack("neural-derive", || {
        derive_machine_keypair(
            root,
            IdentityId::new(spec.identity_id),
            MachineId::new(spec.machine_id),
            spec.epoch,
            spec.capabilities,
        )
    })?;
    let public_key = keypair.public_key();
    Ok(DerivedMachineKey {
        machine_id: spec.machine_id,
        epoch: spec.epoch,
        capabilities: spec.capabilities,
        did: public_key.did(),
        public_key,
        keypair: Arc::new(keypair),
    })
}

fn on_big_stack<T: Send>(
    name: &str,
    f: impl FnOnce() -> Result<T, CryptoError> + Send,
) -> Result<T, String> {
    std::thread::scope(|scope| {
        let handle = std::thread::Builder::new()
            .name(name.to_owned())
            .stack_size(DERIVE_STACK_SIZE)
            .spawn_scoped(scope, f)
            .map_err(|e| format!("spawn {name} thread: {e}"))?;
        handle
            .join()
            .map_err(|_| format!("{name} thread panicked"))?
            .map_err(|e| format!("{name}: {e}"))
    })
}
