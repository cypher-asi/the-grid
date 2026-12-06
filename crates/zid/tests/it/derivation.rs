use zid::testkit::derive_machine_keypair_from_seed;
use zid::{derive_identity_signing_key, derive_machine_keypair, IdentityId, MachineId, NeuralKey};

use crate::{caps, identity, machine, IDENTITY, MACHINE};

#[test]
fn identity_derivation_is_deterministic() {
    assert_eq!(
        identity(0x42).verifying_key(),
        identity(0x42).verifying_key()
    );
    assert_ne!(
        identity(0x42).verifying_key(),
        identity(0x43).verifying_key()
    );
}

#[test]
fn machine_derivation_is_deterministic() {
    assert_eq!(machine(0x77).public_key(), machine(0x77).public_key());
    assert_eq!(
        machine(0x77).public_key().to_bytes(),
        machine(0x77).public_key().to_bytes()
    );
}

#[test]
fn testkit_matches_neural_key_derivation() {
    let nk = NeuralKey::from_bytes([0x42; 32]);
    let isk = derive_identity_signing_key(&nk, IDENTITY).unwrap();
    assert_eq!(isk.verifying_key(), identity(0x42).verifying_key());
    let mk = derive_machine_keypair(&nk, IDENTITY, MACHINE, 1, caps()).unwrap();
    assert_eq!(mk.public_key(), machine(0x42).public_key());
}

#[test]
fn every_derivation_input_changes_the_machine_key() {
    let base = machine(0x77).public_key();
    let other_epoch = derive_machine_keypair_from_seed([0x77; 32], IDENTITY, MACHINE, 2, caps())
        .unwrap()
        .public_key();
    let other_machine =
        derive_machine_keypair_from_seed([0x77; 32], IDENTITY, MachineId::new([9; 16]), 1, caps())
            .unwrap()
            .public_key();
    let other_identity =
        derive_machine_keypair_from_seed([0x77; 32], IdentityId::new([9; 16]), MACHINE, 1, caps())
            .unwrap()
            .public_key();
    for other in [other_epoch, other_machine, other_identity] {
        assert_ne!(base.ml_dsa_bytes(), other.ml_dsa_bytes());
        assert_ne!(base.ml_kem_bytes(), other.ml_kem_bytes());
    }
}

#[test]
fn machine_key_carries_capabilities_and_epoch() {
    let mk = machine(0x10);
    assert_eq!(mk.capabilities(), caps());
    assert_eq!(mk.epoch(), 1);
    let pk = mk.public_key();
    assert_eq!(pk.capabilities(), caps());
    assert_eq!(pk.epoch(), 1);
    assert_eq!(pk.ml_dsa_bytes().len(), zid::ML_DSA_87_VERIFYING_KEY_LEN);
    assert_eq!(
        pk.ml_kem_bytes().len(),
        zid::ML_KEM_1024_ENCAPSULATION_KEY_LEN
    );
}

#[test]
fn identity_and_machine_keys_are_separate() {
    let isk = identity(0x55);
    let pk = machine(0x55).public_key();
    assert_ne!(isk.fingerprint(), pk.fingerprint());
}
