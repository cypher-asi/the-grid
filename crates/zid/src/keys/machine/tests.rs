use super::*;
use crate::keys::identity::IdentityVerifyingKey;
use crate::ops::signing::SignatureAlgorithm;

fn keypair(tag: u8) -> MachineKeyPair {
    MachineKeyPair::from_seeds(
        &[tag; 32],
        &[tag.wrapping_add(1); 64],
        MachineKeyCapabilities::SIGN | MachineKeyCapabilities::ENCRYPT,
        7,
    )
}

#[test]
fn from_seeds_is_deterministic() {
    assert_eq!(keypair(1).public_key(), keypair(1).public_key());
    assert_ne!(keypair(1).public_key(), keypair(2).public_key());
}

#[test]
fn sign_verify_round_trip_and_tamper_rejection() {
    let kp = keypair(3);
    let pk = kp.public_key();
    let sig = kp.sign(b"message").unwrap();
    assert!(pk.verify(b"message", &sig).is_ok());
    assert!(pk.verify(b"messagE", &sig).is_err());

    let mut bytes = sig.to_bytes();
    bytes[10] ^= 0x01;
    let tampered = Signature::from_bytes(&bytes).unwrap();
    assert!(pk.verify(b"message", &tampered).is_err());
    assert!(keypair(4).public_key().verify(b"message", &sig).is_err());
}

#[test]
fn public_key_encoding_layout() {
    let pk = keypair(5).public_key();
    let bytes = pk.to_bytes();
    assert_eq!(bytes.len(), MachinePublicKey::ENCODED_LEN);
    assert_eq!(bytes.len(), 4_173);
    assert_eq!(bytes[0], MACHINE_PUBLIC_KEY_VERSION);
    assert_eq!(&bytes[1..2_593], pk.ml_dsa_bytes().as_slice());
    assert_eq!(&bytes[2_593..4_161], pk.ml_kem_bytes().as_slice());
    assert_eq!(
        &bytes[4_161..4_165],
        &pk.capabilities().bits().to_le_bytes()
    );
    assert_eq!(&bytes[4_165..], &7u64.to_le_bytes());
    assert_eq!(MachinePublicKey::from_bytes(&bytes).unwrap(), pk);
}

#[test]
fn public_key_rejects_wrong_version() {
    let mut bytes = keypair(6).public_key().to_bytes();
    for version in [0u8, 2, 0xFF] {
        bytes[0] = version;
        assert!(matches!(
            MachinePublicKey::from_bytes(&bytes),
            Err(CryptoError::UnknownAlgorithm { .. })
        ));
    }
}

#[test]
fn public_key_rejects_wrong_length() {
    let good = keypair(7).public_key().to_bytes();
    for len in [0, 1, good.len() - 1, good.len() + 1] {
        let mut bytes = good.clone();
        bytes.resize(len, 0);
        assert!(matches!(
            MachinePublicKey::from_bytes(&bytes),
            Err(CryptoError::InvalidLength { .. })
        ));
    }
}

#[test]
fn public_key_rejects_invalid_kem_key() {
    let mut bytes = keypair(8).public_key().to_bytes();
    // 0xFF everywhere packs coefficients of 4095, above q = 3329.
    bytes[2_593..4_161].fill(0xFF);
    assert!(matches!(
        MachinePublicKey::from_bytes(&bytes),
        Err(CryptoError::InvalidEncoding(_))
    ));
}

#[test]
fn public_key_rejects_unknown_capability_bits() {
    let mut bytes = keypair(9).public_key().to_bytes();
    bytes[4_161..4_165].copy_from_slice(&0x100u32.to_le_bytes());
    assert!(matches!(
        MachinePublicKey::from_bytes(&bytes),
        Err(CryptoError::InvalidEncoding(_))
    ));
}

#[test]
fn fingerprint_matches_identity_scheme() {
    let pk = keypair(10).public_key();
    let mut encoded = vec![SignatureAlgorithm::MlDsa87.id()];
    encoded.extend_from_slice(&pk.ml_dsa_bytes());
    let ivk = IdentityVerifyingKey::from_bytes(&encoded).unwrap();
    assert_eq!(ivk.fingerprint(), pk.fingerprint());
    assert_eq!(Fingerprint::from_did(&pk.did()).unwrap(), pk.fingerprint());
}

#[test]
fn encapsulate_decapsulate_round_trip() {
    let kp = keypair(11);
    let (sent, bundle) = kp.public_key().encapsulate().unwrap();
    let received = kp.decapsulate(&bundle).unwrap();
    assert_eq!(sent.as_bytes(), received.as_bytes());
}

#[test]
fn wrong_keypair_gets_a_different_secret() {
    let (sent, bundle) = keypair(12).public_key().encapsulate().unwrap();
    let other = keypair(13).decapsulate(&bundle).unwrap();
    assert_ne!(sent.as_bytes(), other.as_bytes());
}

#[test]
fn debug_output_redacts_secrets() {
    let text = format!("{:?}", keypair(14));
    assert!(text.starts_with("MachineKeyPair"));
    assert!(text.contains("did:zid:"));
    assert!(!text.contains("signing"));
}

#[test]
fn signing_key_verifies_and_fingerprints_like_the_machine_key() {
    let kp = keypair(9);
    let pk = kp.public_key();
    let signing = pk.signing_key();
    assert_eq!(signing.fingerprint(), pk.fingerprint());
    assert_eq!(signing.did(), pk.did());
    let decoded = IdentityVerifyingKey::from_bytes(&signing.to_bytes()).unwrap();
    let sig = kp.sign(b"append").unwrap();
    assert!(decoded.verify(b"append", &sig).is_ok());
    assert!(decoded.verify(b"other", &sig).is_err());
}
