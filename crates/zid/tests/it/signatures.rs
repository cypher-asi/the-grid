use zid::{
    CryptoError, IdentitySigningKey, IdentityVerifyingKey, MachinePublicKey, Signature,
    SignatureAlgorithm, MACHINE_PUBLIC_KEY_VERSION, ML_DSA_87_SIGNATURE_LEN,
    ML_DSA_87_VERIFYING_KEY_LEN,
};

use crate::{fixed_neural_key, machine_keypair, IDENTITY};

fn identity_key() -> IdentitySigningKey {
    zid::derive_identity_signing_key(&fixed_neural_key(), IDENTITY).unwrap()
}

#[test]
fn identity_sign_verify_round_trip() {
    let sk = identity_key();
    let vk = sk.verifying_key();
    let sig = sk.sign(b"hello grid").unwrap();
    assert_eq!(sig.algorithm(), SignatureAlgorithm::MlDsa87);
    assert_eq!(sig.as_bytes().len(), ML_DSA_87_SIGNATURE_LEN);
    assert!(vk.verify(b"hello grid", &sig).is_ok());

    let decoded = Signature::from_bytes(&sig.to_bytes()).unwrap();
    assert_eq!(decoded, sig);
    assert!(vk.verify(b"hello grid", &decoded).is_ok());
}

#[test]
fn machine_sign_verify_round_trip() {
    let kp = machine_keypair(&fixed_neural_key(), 0);
    let pk = kp.public_key();
    let sig = kp.sign(b"machine msg").unwrap();
    assert!(pk.verify(b"machine msg", &sig).is_ok());
    assert!(pk.signing_key().verify(b"machine msg", &sig).is_ok());
}

#[test]
fn tampered_message_is_rejected() {
    let sk = identity_key();
    let sig = sk.sign(b"original").unwrap();
    assert!(matches!(
        sk.verifying_key().verify(b"originaL", &sig),
        Err(CryptoError::SignatureVerifyFailed)
    ));
}

#[test]
fn tampered_signature_is_rejected() {
    let sk = identity_key();
    let vk = sk.verifying_key();
    let sig = sk.sign(b"msg").unwrap();
    for pos in [1, 100, ML_DSA_87_SIGNATURE_LEN] {
        let mut bytes = sig.to_bytes();
        bytes[pos] ^= 0x01;
        // Either the encoding is rejected outright or verification fails.
        if let Ok(bad) = Signature::from_bytes(&bytes) {
            assert!(vk.verify(b"msg", &bad).is_err(), "tamper at {pos} accepted");
        }
    }
}

#[test]
fn signature_from_other_key_is_rejected() {
    let sig = identity_key().sign(b"msg").unwrap();
    let other = IdentitySigningKey::from_seed(&[0x77; 32]).verifying_key();
    assert!(other.verify(b"msg", &sig).is_err());
    let machine = machine_keypair(&fixed_neural_key(), 0).public_key();
    assert!(machine.verify(b"msg", &sig).is_err());
}

#[test]
fn signature_decoding_is_strict() {
    let bytes = identity_key().sign(b"msg").unwrap().to_bytes();
    assert_eq!(bytes[0], SignatureAlgorithm::MlDsa87.id());

    let mut wrong_tag = bytes.clone();
    wrong_tag[0] = 0;
    assert!(matches!(
        Signature::from_bytes(&wrong_tag),
        Err(CryptoError::UnknownAlgorithm { id: 0, .. })
    ));
    assert!(matches!(
        Signature::from_bytes(&bytes[..bytes.len() - 1]),
        Err(CryptoError::InvalidLength { .. })
    ));
    let mut long = bytes.clone();
    long.push(0);
    assert!(matches!(
        Signature::from_bytes(&long),
        Err(CryptoError::InvalidLength { .. })
    ));
    assert!(Signature::from_bytes(&[]).is_err());
    assert!(Signature::from_bytes(&bytes[..1]).is_err());
}

#[test]
fn identity_key_decoding_is_strict() {
    let vk = identity_key().verifying_key();
    let bytes = vk.to_bytes();
    assert_eq!(bytes.len(), IdentityVerifyingKey::ENCODED_LEN);
    assert_eq!(bytes.len(), 1 + ML_DSA_87_VERIFYING_KEY_LEN);
    assert_eq!(IdentityVerifyingKey::from_bytes(&bytes).unwrap(), vk);
    assert_eq!(&bytes[1..], vk.ml_dsa_bytes().as_slice());

    let mut wrong_tag = bytes.clone();
    wrong_tag[0] = 2;
    assert!(matches!(
        IdentityVerifyingKey::from_bytes(&wrong_tag),
        Err(CryptoError::UnknownAlgorithm { id: 2, .. })
    ));
    assert!(matches!(
        IdentityVerifyingKey::from_bytes(&bytes[..bytes.len() - 1]),
        Err(CryptoError::InvalidLength { .. })
    ));
    let mut long = bytes.clone();
    long.push(0);
    assert!(matches!(
        IdentityVerifyingKey::from_bytes(&long),
        Err(CryptoError::InvalidLength { .. })
    ));
    assert!(IdentityVerifyingKey::from_bytes(&[]).is_err());
}

#[test]
fn machine_public_key_decoding_is_strict() {
    let pk = machine_keypair(&fixed_neural_key(), 3).public_key();
    let bytes = pk.to_bytes();
    assert_eq!(bytes.len(), MachinePublicKey::ENCODED_LEN);
    assert_eq!(bytes[0], MACHINE_PUBLIC_KEY_VERSION);
    assert_eq!(MachinePublicKey::from_bytes(&bytes).unwrap(), pk);

    let mut wrong_version = bytes.clone();
    wrong_version[0] = MACHINE_PUBLIC_KEY_VERSION + 1;
    assert!(matches!(
        MachinePublicKey::from_bytes(&wrong_version),
        Err(CryptoError::UnknownAlgorithm { .. })
    ));
    assert!(matches!(
        MachinePublicKey::from_bytes(&bytes[..bytes.len() - 1]),
        Err(CryptoError::InvalidLength { .. })
    ));
    let mut long = bytes.clone();
    long.push(0);
    assert!(matches!(
        MachinePublicKey::from_bytes(&long),
        Err(CryptoError::InvalidLength { .. })
    ));
    assert!(MachinePublicKey::from_bytes(&[]).is_err());
}
