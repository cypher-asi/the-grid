use crate::{decrypt_sector, encrypt_sector, SectorKey};
use grid_core::{ProgramId, SectorId};

use super::test_aad;

#[test]
fn encrypt_decrypt_round_trip() {
    let key = SectorKey::generate();
    let program_id = ProgramId::from([1u8; 32]);
    let sector_id = SectorId::from_bytes(vec![2u8; 16]);
    let aad = test_aad(&program_id, &sector_id);

    let plaintext = b"hello, encrypted world!";
    let sealed = encrypt_sector(plaintext, &key, &aad).expect("encrypt");
    let recovered = decrypt_sector(&sealed, &key, &aad).expect("decrypt");
    assert_eq!(recovered, plaintext);
}

#[test]
fn encrypt_decrypt_empty_plaintext() {
    let key = SectorKey::generate();
    let aad = b"context";
    let sealed = encrypt_sector(b"", &key, aad).expect("encrypt empty");
    let recovered = decrypt_sector(&sealed, &key, aad).expect("decrypt empty");
    assert!(recovered.is_empty());
}

#[test]
fn wrong_key_rejected() {
    let key1 = SectorKey::generate();
    let key2 = SectorKey::generate();
    let aad = b"context";

    let sealed = encrypt_sector(b"secret data", &key1, aad).expect("encrypt");
    let result = decrypt_sector(&sealed, &key2, aad);
    assert!(result.is_err());
}

#[test]
fn aad_mismatch_rejected() {
    let key = SectorKey::generate();
    let sealed = encrypt_sector(b"data", &key, b"aad1").expect("encrypt");
    let result = decrypt_sector(&sealed, &key, b"aad2");
    assert!(result.is_err());
}

#[test]
fn ciphertext_too_short() {
    let key = SectorKey::generate();
    let result = decrypt_sector(&[0u8; 10], &key, b"aad");
    assert!(result.is_err());
}

#[test]
fn sector_key_debug_redacts() {
    let key = SectorKey::generate();
    let debug = format!("{:?}", key);
    assert_eq!(debug, "SectorKey([REDACTED])");
}
