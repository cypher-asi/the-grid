use zid::{
    CryptoError, EncapBundle, KemAlgorithm, MachineKeyCapabilities, MachineKeyPair,
    ML_KEM_1024_CIPHERTEXT_LEN, ML_KEM_1024_ENCAPSULATION_KEY_LEN,
};

use crate::{fixed_neural_key, machine_keypair};

#[test]
fn encapsulate_decapsulate_round_trip() {
    let kp = machine_keypair(&fixed_neural_key(), 0);
    let pk = kp.public_key();
    assert_eq!(pk.ml_kem_bytes().len(), ML_KEM_1024_ENCAPSULATION_KEY_LEN);

    let (sender_secret, bundle) = pk.encapsulate().unwrap();
    assert_eq!(bundle.algorithm(), KemAlgorithm::MlKem1024);
    assert_eq!(bundle.ciphertext().len(), ML_KEM_1024_CIPHERTEXT_LEN);

    let receiver_secret = kp.decapsulate(&bundle).unwrap();
    assert_eq!(sender_secret.as_bytes(), receiver_secret.as_bytes());
}

#[test]
fn round_trip_through_wire_encoding() {
    let kp = machine_keypair(&fixed_neural_key(), 0);
    let (sender_secret, bundle) = kp.public_key().encapsulate().unwrap();
    let decoded = EncapBundle::from_bytes(&bundle.to_bytes()).unwrap();
    assert_eq!(decoded, bundle);
    let receiver_secret = kp.decapsulate(&decoded).unwrap();
    assert_eq!(sender_secret.as_bytes(), receiver_secret.as_bytes());
}

#[test]
fn encapsulation_is_randomized() {
    let pk = machine_keypair(&fixed_neural_key(), 0).public_key();
    let (s1, b1) = pk.encapsulate().unwrap();
    let (s2, b2) = pk.encapsulate().unwrap();
    assert_ne!(b1, b2);
    assert_ne!(s1.as_bytes(), s2.as_bytes());
}

#[test]
fn wrong_keypair_gives_different_secret() {
    let intended = machine_keypair(&fixed_neural_key(), 0);
    let other = machine_keypair(&fixed_neural_key(), 1);
    let unrelated =
        MachineKeyPair::from_seeds(&[5u8; 32], &[6u8; 64], MachineKeyCapabilities::ENCRYPT, 0);
    let (secret, bundle) = intended.public_key().encapsulate().unwrap();
    for kp in [&other, &unrelated] {
        let wrong = kp.decapsulate(&bundle).unwrap();
        assert_ne!(secret.as_bytes(), wrong.as_bytes());
    }
}

#[test]
fn encap_bundle_decoding_is_strict() {
    let kp = machine_keypair(&fixed_neural_key(), 0);
    let (_, bundle) = kp.public_key().encapsulate().unwrap();
    let bytes = bundle.to_bytes();
    assert_eq!(bytes.len(), 1 + ML_KEM_1024_CIPHERTEXT_LEN);
    assert_eq!(bytes[0], KemAlgorithm::MlKem1024.id());

    let mut wrong_tag = bytes.clone();
    wrong_tag[0] = 9;
    assert!(matches!(
        EncapBundle::from_bytes(&wrong_tag),
        Err(CryptoError::UnknownAlgorithm { id: 9, .. })
    ));
    assert!(matches!(
        EncapBundle::from_bytes(&bytes[..bytes.len() - 1]),
        Err(CryptoError::InvalidLength { .. })
    ));
    let mut long = bytes.clone();
    long.push(0);
    assert!(matches!(
        EncapBundle::from_bytes(&long),
        Err(CryptoError::InvalidLength { .. })
    ));
    assert!(EncapBundle::from_bytes(&[]).is_err());
    assert!(matches!(
        EncapBundle::new(KemAlgorithm::MlKem1024, vec![0u8; 32]),
        Err(CryptoError::InvalidLength { .. })
    ));
}
