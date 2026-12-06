//! Root-key operations used by the UI: generate, recover, derive machine
//! keys, the node (network) key, and build the vault plaintext. PQ key
//! generation runs on a thread with a large stack.

use std::sync::Arc;

use zeroize::Zeroizing;
use zid::{
    IdentityId, IdentityVerifyingKey, MachineId, MachineKeyCapabilities, MachineKeyPair, NeuralKey,
    ShamirShare,
};

use super::VaultPlaintext;
use crate::state::DerivedMachineKey;

/// Stack size for threads doing ML-DSA / ML-KEM key generation.
const KEYGEN_STACK_SIZE: usize = 8 * 1024 * 1024;

/// Run `f` on a named thread with a large stack and wait for the result.
pub(crate) fn run_keygen_thread<T: Send + 'static>(
    name: &str,
    f: impl FnOnce() -> T + Send + 'static,
) -> Result<T, String> {
    std::thread::Builder::new()
        .name(name.into())
        .stack_size(KEYGEN_STACK_SIZE)
        .spawn(f)
        .map_err(|e| format!("failed to spawn {name} thread: {e}"))?
        .join()
        .map_err(|_| format!("{name} thread panicked"))
}

/// A root key together with its identity verifying key.
pub(crate) struct LoadedIdentity {
    pub root_key: Arc<NeuralKey>,
    pub verifying_key: IdentityVerifyingKey,
}

fn with_verifying_key(
    root_key: NeuralKey,
    identity_id: [u8; 16],
) -> Result<LoadedIdentity, zid::CryptoError> {
    let verifying_key =
        zid::derive_identity_signing_key(&root_key, IdentityId::new(identity_id))?.verifying_key();
    Ok(LoadedIdentity {
        root_key: Arc::new(root_key),
        verifying_key,
    })
}

/// Generate a fresh root key (OS randomness, entropy-checked).
pub(crate) fn generate_identity(identity_id: [u8; 16]) -> Result<LoadedIdentity, String> {
    run_keygen_thread("neural-keygen", move || {
        with_verifying_key(NeuralKey::generate()?, identity_id)
    })?
    .map_err(|e| e.to_string())
}

/// Combine Shamir shares into the root key.
pub(crate) fn recover_identity(
    shares: Vec<ShamirShare>,
    identity_id: [u8; 16],
) -> Result<LoadedIdentity, String> {
    run_keygen_thread("neural-recover", move || {
        with_verifying_key(super::recover_root_key(&shares)?, identity_id)
    })?
    .map_err(|e| e.to_string())
}

/// Derive a machine key pair from the root key.
pub(crate) fn derive_machine_key(
    root_key: &Arc<NeuralKey>,
    identity_id: [u8; 16],
    machine_id: [u8; 16],
    epoch: u64,
    caps: MachineKeyCapabilities,
) -> Result<MachineKeyPair, String> {
    let root_key = Arc::clone(root_key);
    run_keygen_thread("neural-derive", move || {
        zid::derive_machine_keypair(
            &root_key,
            IdentityId::new(identity_id),
            MachineId::new(machine_id),
            epoch,
            caps,
        )
    })?
    .map_err(|e| e.to_string())
}

/// Generate a fresh ML-DSA-87 node (network) key.
pub(crate) fn generate_node_key() -> Result<grid_net::NodeKey, String> {
    run_keygen_thread("node-keygen", grid_net::NodeKey::generate)?.map_err(|e| e.to_string())
}

/// Rebuild the node key from its persisted seed.
pub(crate) fn node_key_from_seed(seed: &[u8; 32]) -> Result<grid_net::NodeKey, String> {
    let seed = Zeroizing::new(*seed);
    run_keygen_thread("node-key", move || grid_net::NodeKey::from_seed(&seed))
}

/// Build the vault plaintext for the identity's latest machine key.
/// `node_key_seed` is the node key seed (all zeros if not set yet).
pub(crate) fn build_plaintext(
    root_key: &NeuralKey,
    identity_id: [u8; 16],
    machine_key: &DerivedMachineKey,
    node_key_seed: &[u8; 32],
) -> VaultPlaintext {
    VaultPlaintext {
        root_key: *root_key.as_bytes(),
        identity_id,
        machine_id: machine_key.machine_id,
        epoch: machine_key.epoch,
        capabilities: machine_key.capabilities.bits(),
        node_key_seed: *node_key_seed,
    }
}
