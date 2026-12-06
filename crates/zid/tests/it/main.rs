//! Integration tests for the public zid API.

mod derivation;
mod dids;
mod encapsulation;
mod shares;
mod signatures;

use zid::testkit::{derive_identity_signing_key_from_seed, derive_machine_keypair_from_seed};
use zid::{IdentityId, IdentitySigningKey, MachineId, MachineKeyCapabilities, MachineKeyPair};

const IDENTITY: IdentityId = IdentityId::new([
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
]);
const MACHINE: MachineId = MachineId::new([
    0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF, 0xB0,
]);

fn caps() -> MachineKeyCapabilities {
    MachineKeyCapabilities::SIGN | MachineKeyCapabilities::ENCRYPT
}

fn identity(seed: u8) -> IdentitySigningKey {
    derive_identity_signing_key_from_seed([seed; 32], IDENTITY).unwrap()
}

fn machine(seed: u8) -> MachineKeyPair {
    derive_machine_keypair_from_seed([seed; 32], IDENTITY, MACHINE, 1, caps()).unwrap()
}
