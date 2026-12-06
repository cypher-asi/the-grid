use grid_core::{ProgramId, SectorId};
use zid::testkit::derive_machine_keypair_from_seed;
use zid::{IdentityId, MachineId, MachineKeyCapabilities, MachineKeyPair};

mod aead;
mod envelope;
mod padding;
mod poseidon;

fn test_aad(program_id: &ProgramId, sector_id: &SectorId) -> Vec<u8> {
    let mut aad = Vec::new();
    aad.extend_from_slice(program_id.as_bytes());
    aad.extend_from_slice(sector_id.as_bytes());
    aad
}

fn make_keypair(seed: u8) -> MachineKeyPair {
    let mut nk_bytes = [0u8; 32];
    nk_bytes[0] = seed;
    derive_machine_keypair_from_seed(
        nk_bytes,
        IdentityId::new([seed; 16]),
        MachineId::new([seed; 16]),
        0,
        MachineKeyCapabilities::all(),
    )
    .expect("keypair derivation")
}
