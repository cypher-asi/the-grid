//! Integration tests for the public zid API.

mod derivation;
mod dids;
mod encapsulation;
mod shares;
mod signatures;

use zid::{IdentityId, MachineId, MachineKeyCapabilities, MachineKeyPair, NeuralKey};

/// A fixed root secret with enough variety to pass entropy validation.
pub(crate) fn fixed_neural_key() -> NeuralKey {
    let mut bytes = [0u8; 32];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(97).wrapping_add(13);
    }
    NeuralKey::from_bytes(bytes)
}

pub(crate) const IDENTITY: IdentityId = IdentityId::new([0x11; 16]);
pub(crate) const MACHINE: MachineId = MachineId::new([0x22; 16]);

pub(crate) fn machine_keypair(nk: &NeuralKey, epoch: u64) -> MachineKeyPair {
    zid::derive_machine_keypair(
        nk,
        IDENTITY,
        MACHINE,
        epoch,
        MachineKeyCapabilities::FULL_DEVICE,
    )
    .unwrap()
}
