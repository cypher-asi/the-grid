use zid::{CryptoError, Fingerprint, DID_PREFIX};

use crate::{identity, machine};

#[test]
fn identity_did_round_trip() {
    let vk = identity(0x42).verifying_key();
    let did = vk.did();
    assert!(did.starts_with(DID_PREFIX));
    assert_eq!(Fingerprint::from_did(&did).unwrap(), vk.fingerprint());
    assert!(vk.matches_did(&did).is_ok());
    assert_eq!(identity(0x42).did(), did);
}

#[test]
fn machine_did_round_trip() {
    let pk = machine(0x42).public_key();
    let fp = Fingerprint::from_did(&pk.did()).unwrap();
    assert_eq!(fp, pk.fingerprint());
    assert_eq!(fp.to_did(), pk.did());
}

#[test]
fn dids_are_deterministic_and_key_bound() {
    assert_eq!(identity(1).did(), identity(1).did());
    assert_ne!(identity(1).did(), identity(2).did());
    assert_eq!(machine(1).public_key().did(), machine(1).public_key().did());
    assert_ne!(machine(1).public_key().did(), machine(2).public_key().did());
}

#[test]
fn did_of_another_key_does_not_match() {
    let vk = identity(0x42).verifying_key();
    assert!(matches!(
        vk.matches_did(&identity(0x43).did()),
        Err(CryptoError::FingerprintMismatch)
    ));
}

#[test]
fn malformed_dids_rejected() {
    let did = identity(0x42).did();
    let body = did.strip_prefix(DID_PREFIX).unwrap();
    for bad in [
        "did:web:example.com".to_string(),
        format!("did:key:z{body}"),
        format!("did:zid:{body}!!"),
        format!("did:zid:{}", bs58::encode([1u8; 31]).into_string()),
        format!("did:zid:{}", bs58::encode([1u8; 33]).into_string()),
        "did:zid:".to_string(),
    ] {
        assert!(
            matches!(Fingerprint::from_did(&bad), Err(CryptoError::InvalidDid(_))),
            "accepted {bad}"
        );
    }
}
