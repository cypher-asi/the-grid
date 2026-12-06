use zid::{
    CryptoError, IdentityVerifyingKey, MachinePublicKey, Signature, SignatureAlgorithm,
    ML_DSA_87_SIGNATURE_LEN,
};

use crate::{identity, machine};

#[test]
fn identity_sign_verify_round_trip() {
    let isk = identity(0x42);
    let sig = isk.sign(b"hello, zid").unwrap();
    assert_eq!(sig.algorithm(), SignatureAlgorithm::MlDsa87);
    assert_eq!(sig.as_bytes().len(), ML_DSA_87_SIGNATURE_LEN);
    assert!(isk.verifying_key().verify(b"hello, zid", &sig).is_ok());
}

#[test]
fn machine_sign_verify_round_trip() {
    let mk = machine(0xBB);
    let sig = mk.sign(b"machine message").unwrap();
    assert!(mk.public_key().verify(b"machine message", &sig).is_ok());
}

#[test]
fn wrong_message_and_wrong_key_rejected() {
    let isk = identity(0x42);
    let sig = isk.sign(b"correct").unwrap();
    assert!(isk.verifying_key().verify(b"wrong", &sig).is_err());
    assert!(identity(0x43)
        .verifying_key()
        .verify(b"correct", &sig)
        .is_err());
    assert!(machine(0x42).public_key().verify(b"correct", &sig).is_err());
}

#[test]
fn tampered_signatures_rejected() {
    let isk = identity(0x42);
    let vk = isk.verifying_key();
    let encoded = isk.sign(b"test").unwrap().to_bytes();
    for position in [1, 100, encoded.len() / 2, encoded.len() - 1] {
        let mut bytes = encoded.clone();
        bytes[position] ^= 0x01;
        let sig = Signature::from_bytes(&bytes).unwrap();
        assert!(
            matches!(
                vk.verify(b"test", &sig),
                Err(CryptoError::SignatureVerifyFailed)
            ),
            "tampered byte {position} accepted"
        );
    }
    let mut zeroed = vec![0u8; encoded.len()];
    zeroed[0] = SignatureAlgorithm::MlDsa87.id();
    let sig = Signature::from_bytes(&zeroed).unwrap();
    assert!(vk.verify(b"test", &sig).is_err());
}

#[test]
fn signature_bytes_round_trip() {
    let sig = identity(0x42).sign(b"round trip").unwrap();
    let bytes = sig.to_bytes();
    assert_eq!(bytes.len(), Signature::ML_DSA_87_ENCODED_LEN);
    assert_eq!(bytes[0], 1);
    assert_eq!(Signature::from_bytes(&bytes).unwrap(), sig);
}

#[test]
fn signature_strict_decoding() {
    let good = identity(0x42).sign(b"x").unwrap().to_bytes();
    let mut wrong_alg = good.clone();
    wrong_alg[0] = 2;
    assert!(matches!(
        Signature::from_bytes(&wrong_alg),
        Err(CryptoError::UnknownAlgorithm { .. })
    ));
    for len in [0, 1, 64, good.len() - 1, good.len() + 1] {
        let mut bytes = good.clone();
        bytes.resize(len, 0);
        assert!(Signature::from_bytes(&bytes).is_err(), "accepted len {len}");
    }
}

#[test]
fn identity_verifying_key_strict_decoding() {
    let vk = identity(0x42).verifying_key();
    let good = vk.to_bytes();
    assert_eq!(good.len(), IdentityVerifyingKey::ENCODED_LEN);
    assert_eq!(good[0], SignatureAlgorithm::MlDsa87.id());
    assert_eq!(IdentityVerifyingKey::from_bytes(&good).unwrap(), vk);

    for id in [0u8, 2, 0xFF] {
        let mut bytes = good.clone();
        bytes[0] = id;
        assert!(matches!(
            IdentityVerifyingKey::from_bytes(&bytes),
            Err(CryptoError::UnknownAlgorithm { .. })
        ));
    }
    for len in [0, 1, good.len() - 1, good.len() + 1] {
        let mut bytes = good.clone();
        bytes.resize(len, 0);
        assert!(
            IdentityVerifyingKey::from_bytes(&bytes).is_err(),
            "accepted len {len}"
        );
    }
}

#[test]
fn machine_public_key_bytes_round_trip_and_verify() {
    let mk = machine(0x21);
    let decoded = MachinePublicKey::from_bytes(&mk.public_key().to_bytes()).unwrap();
    assert_eq!(decoded, mk.public_key());
    let sig = mk.sign(b"after decode").unwrap();
    assert!(decoded.verify(b"after decode", &sig).is_ok());
}

#[test]
fn machine_public_key_strict_decoding() {
    let good = machine(0x22).public_key().to_bytes();
    let mut wrong_version = good.clone();
    wrong_version[0] = 2;
    assert!(matches!(
        MachinePublicKey::from_bytes(&wrong_version),
        Err(CryptoError::UnknownAlgorithm { .. })
    ));
    for len in [0, 1, good.len() - 8, good.len() - 1, good.len() + 1] {
        let mut bytes = good.clone();
        bytes.resize(len, 0);
        assert!(matches!(
            MachinePublicKey::from_bytes(&bytes),
            Err(CryptoError::InvalidLength { .. })
        ));
    }
}
