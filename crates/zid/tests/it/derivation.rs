use zid::testkit::{derive_identity_signing_key_from_seed, derive_machine_keypair_from_seed};
use zid::{IdentityId, MachineId, MachineKeyCapabilities, NeuralKey};

use crate::{fixed_neural_key, machine_keypair, IDENTITY, MACHINE};

#[test]
fn identity_derivation_is_deterministic() {
    let a = zid::derive_identity_signing_key(&fixed_neural_key(), IDENTITY).unwrap();
    let b = zid::derive_identity_signing_key(&fixed_neural_key(), IDENTITY).unwrap();
    assert_eq!(a.verifying_key(), b.verifying_key());
}

#[test]
fn machine_derivation_is_deterministic() {
    let nk = fixed_neural_key();
    let a = machine_keypair(&nk, 5).public_key();
    let b = machine_keypair(&nk, 5).public_key();
    assert_eq!(a, b);
    assert_eq!(a.to_bytes(), b.to_bytes());
    assert_eq!(a.epoch(), 5);
    assert_eq!(a.capabilities(), MachineKeyCapabilities::FULL_DEVICE);
}

#[test]
fn identity_id_separates_keys() {
    let nk = fixed_neural_key();
    let a = zid::derive_identity_signing_key(&nk, IDENTITY).unwrap();
    let b = zid::derive_identity_signing_key(&nk, IdentityId::new([0x12; 16])).unwrap();
    assert_ne!(a.fingerprint(), b.fingerprint());
}

#[test]
fn machine_inputs_separate_keys() {
    let nk = fixed_neural_key();
    let caps = MachineKeyCapabilities::SIGN;
    let base = zid::derive_machine_keypair(&nk, IDENTITY, MACHINE, 0, caps)
        .unwrap()
        .public_key();
    let variants = [
        zid::derive_machine_keypair(&nk, IdentityId::new([0x99; 16]), MACHINE, 0, caps),
        zid::derive_machine_keypair(&nk, IDENTITY, MachineId::new([0x99; 16]), 0, caps),
        zid::derive_machine_keypair(&nk, IDENTITY, MACHINE, 1, caps),
    ];
    for kp in variants {
        let pk = kp.unwrap().public_key();
        assert_ne!(pk.ml_dsa_bytes(), base.ml_dsa_bytes());
        assert_ne!(pk.ml_kem_bytes(), base.ml_kem_bytes());
    }
}

#[test]
fn capabilities_do_not_change_key_material() {
    let nk = fixed_neural_key();
    let a = zid::derive_machine_keypair(&nk, IDENTITY, MACHINE, 0, MachineKeyCapabilities::SIGN)
        .unwrap()
        .public_key();
    let b = zid::derive_machine_keypair(&nk, IDENTITY, MACHINE, 0, MachineKeyCapabilities::FETCH)
        .unwrap()
        .public_key();
    assert_eq!(a.ml_dsa_bytes(), b.ml_dsa_bytes());
    assert_ne!(a.to_bytes(), b.to_bytes());
}

#[test]
fn identity_and_machine_labels_are_distinct() {
    let nk = fixed_neural_key();
    let identity = zid::derive_identity_signing_key(&nk, IDENTITY).unwrap();
    let machine = machine_keypair(&nk, 0).public_key();
    assert_ne!(
        identity.verifying_key().ml_dsa_bytes(),
        machine.ml_dsa_bytes()
    );
    assert_ne!(identity.did(), machine.did());
}

#[test]
fn different_neural_keys_give_different_keys() {
    let a = zid::derive_identity_signing_key(&fixed_neural_key(), IDENTITY).unwrap();
    let nk = NeuralKey::generate().unwrap();
    let b = zid::derive_identity_signing_key(&nk, IDENTITY).unwrap();
    assert_ne!(a.fingerprint(), b.fingerprint());
}

#[test]
fn testkit_matches_neural_key_derivation() {
    let nk = fixed_neural_key();
    let seed = *nk.as_bytes();
    let via_seed = derive_identity_signing_key_from_seed(seed, IDENTITY).unwrap();
    let via_nk = zid::derive_identity_signing_key(&nk, IDENTITY).unwrap();
    assert_eq!(via_seed.verifying_key(), via_nk.verifying_key());

    let caps = MachineKeyCapabilities::FULL_DEVICE;
    let m_seed = derive_machine_keypair_from_seed(seed, IDENTITY, MACHINE, 2, caps).unwrap();
    let m_nk = zid::derive_machine_keypair(&nk, IDENTITY, MACHINE, 2, caps).unwrap();
    assert_eq!(m_seed.public_key(), m_nk.public_key());
}
