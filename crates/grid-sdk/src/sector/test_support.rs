//! Test keys and ids shared by the sector module's unit tests.

use grid_core::{ProgramId, SectorId};
use zid::testkit::derive_machine_keypair_from_seed;
use zid::{IdentityId, MachineId, MachineKeyCapabilities, MachineKeyPair};

pub(super) fn machine_key(seed: u8) -> MachineKeyPair {
    derive_machine_keypair_from_seed(
        [seed; 32],
        IdentityId::new([seed; 16]),
        MachineId::new([seed; 16]),
        0,
        MachineKeyCapabilities::SIGN,
    )
    .expect("machine key")
}

pub(super) fn pid() -> ProgramId {
    ProgramId::from([7u8; 32])
}

pub(super) fn sid() -> SectorId {
    SectorId::from_bytes(vec![9u8; 32])
}
