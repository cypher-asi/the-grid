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
    pub did: String,
}

/// Resolve an existing lookup key without replacing a legacy DID with v3.
pub(crate) fn checked_did(
    key: &IdentityVerifyingKey,
    recorded: &str,
) -> Result<(), zid::CryptoError> {
    let expected = zid::Fingerprint::from_did(recorded)?;
    let actual = match expected.version() {
        zid::FingerprintVersion::V2 => key.fingerprint_v2(),
        zid::FingerprintVersion::V3 => key.fingerprint(),
        _ => {
            return Err(zid::CryptoError::InvalidEncoding(
                "unsupported profile fingerprint version",
            ))
        }
    };
    if actual != expected {
        return Err(zid::CryptoError::FingerprintMismatch);
    }
    Ok(())
}

fn with_verifying_key(
    root_key: NeuralKey,
    identity_id: [u8; 16],
) -> Result<LoadedIdentity, zid::CryptoError> {
    let verifying_key =
        zid::derive_identity_signing_key(&root_key, IdentityId::new(identity_id))?.verifying_key();
    Ok(LoadedIdentity {
        root_key: Arc::new(root_key),
        did: verifying_key.did(),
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
    expected_did: Option<String>,
) -> Result<LoadedIdentity, String> {
    run_keygen_thread("neural-recover", move || {
        let mut loaded = with_verifying_key(super::recover_root_key(&shares)?, identity_id)?;
        if let Some(recorded) = expected_did {
            checked_did(&loaded.verifying_key, &recorded)?;
            loaded.did = recorded;
        }
        Ok::<_, zid::CryptoError>(loaded)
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
) -> Result<(MachineKeyPair, zid::MachineCertificate), String> {
    let root_key = Arc::clone(root_key);
    run_keygen_thread("neural-derive", move || {
        let identity_id = IdentityId::new(identity_id);
        let machine_id = MachineId::new(machine_id);
        let signer = zid::derive_identity_signing_key(&root_key, identity_id)?;
        let machine = zid::derive_machine_keypair(&root_key, identity_id, machine_id, epoch, caps)?;
        let certificate = zid::MachineCertificate::issue(
            &signer,
            identity_id,
            &machine.public_key(),
            machine_id,
            epoch,
            caps,
        )?;
        Ok::<_, zid::CryptoError>((machine, certificate))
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
) -> Result<VaultPlaintext, String> {
    if machine_key.keypair.capabilities() != machine_key.capabilities
        || machine_key.keypair.epoch() != machine_key.epoch
    {
        return Err("machine metadata does not match the derived key".into());
    }
    Ok(VaultPlaintext {
        root_key: *root_key.as_bytes(),
        identity_id,
        machine_id: machine_key.machine_id,
        epoch: machine_key.epoch,
        capabilities: machine_key.capabilities.bits(),
        node_key_seed: *node_key_seed,
    })
}
