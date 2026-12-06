use zid::{CryptoError, EncapBundle, KemAlgorithm, MachinePublicKey, ML_KEM_1024_CIPHERTEXT_LEN};

use crate::machine;

#[test]
fn encapsulate_decapsulate_round_trip() {
    let recipient = machine(0xBB);
    let (sent, bundle) = recipient.public_key().encapsulate().unwrap();
    let received = recipient.decapsulate(&bundle).unwrap();
    assert_eq!(sent.as_bytes(), received.as_bytes());
}

#[test]
fn encapsulation_is_randomized() {
    let pk = machine(0xBB).public_key();
    let (a, bundle_a) = pk.encapsulate().unwrap();
    let (b, bundle_b) = pk.encapsulate().unwrap();
    assert_ne!(a.as_bytes(), b.as_bytes());
    assert_ne!(bundle_a, bundle_b);
}

#[test]
fn decoded_public_key_and_bundle_still_work() {
    let recipient = machine(0xCC);
    let pk = MachinePublicKey::from_bytes(&recipient.public_key().to_bytes()).unwrap();
    let (sent, bundle) = pk.encapsulate().unwrap();
    let bundle = EncapBundle::from_bytes(&bundle.to_bytes()).unwrap();
    let received = recipient.decapsulate(&bundle).unwrap();
    assert_eq!(sent.as_bytes(), received.as_bytes());
}

#[test]
fn wrong_keypair_derives_a_different_secret() {
    let (sent, bundle) = machine(0xBB).public_key().encapsulate().unwrap();
    // ML-KEM implicit rejection: no error, just an unrelated secret.
    let other = machine(0xAA).decapsulate(&bundle).unwrap();
    assert_ne!(sent.as_bytes(), other.as_bytes());
}

#[test]
fn tampered_ciphertext_derives_a_different_secret() {
    let recipient = machine(0xBB);
    let (sent, bundle) = recipient.public_key().encapsulate().unwrap();
    let mut bytes = bundle.to_bytes();
    bytes[1] ^= 0x01;
    let tampered = EncapBundle::from_bytes(&bytes).unwrap();
    let received = recipient.decapsulate(&tampered).unwrap();
    assert_ne!(sent.as_bytes(), received.as_bytes());
}

#[test]
fn bundle_layout_and_strict_decoding() {
    let (_, bundle) = machine(0xBB).public_key().encapsulate().unwrap();
    assert_eq!(bundle.algorithm(), KemAlgorithm::MlKem1024);
    assert_eq!(bundle.ciphertext().len(), ML_KEM_1024_CIPHERTEXT_LEN);
    let good = bundle.to_bytes();
    assert_eq!(good.len(), EncapBundle::ML_KEM_1024_ENCODED_LEN);
    assert_eq!(good[0], KemAlgorithm::MlKem1024.id());
    assert_eq!(EncapBundle::from_bytes(&good).unwrap(), bundle);

    let mut wrong_alg = good.clone();
    wrong_alg[0] = 0;
    assert!(matches!(
        EncapBundle::from_bytes(&wrong_alg),
        Err(CryptoError::UnknownAlgorithm { .. })
    ));
    for len in [0, 1, 31, good.len() - 1, good.len() + 1] {
        let mut bytes = good.clone();
        bytes.resize(len, 0);
        assert!(
            EncapBundle::from_bytes(&bytes).is_err(),
            "accepted len {len}"
        );
    }
    assert!(EncapBundle::new(KemAlgorithm::MlKem1024, vec![0; 10]).is_err());
}

#[test]
fn shared_secret_debug_is_redacted() {
    let (secret, _) = machine(0xBB).public_key().encapsulate().unwrap();
    assert!(format!("{secret:?}").contains("REDACTED"));
}
