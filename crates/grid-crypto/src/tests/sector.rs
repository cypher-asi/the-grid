use grid_core::{ProgramDescriptor, ProgramId, SectorId};

use super::{make_keypair, test_aad};
use crate::{decrypt_sector, encrypt_sector, unwrap_sector_key, wrap_sector_key, SectorKey};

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
fn full_encrypt_wrap_unwrap_decrypt() {
    let sender_kp = make_keypair(5);
    let recipient_kp = make_keypair(6);

    let descriptor = ProgramDescriptor {
        name: "test-program".into(),
        version: "1".into(),
    };
    let program_id = descriptor.program_id().expect("program_id");
    let sector_id = SectorId::from_bytes(b"test-sector".to_vec());
    let aad = test_aad(&program_id, &sector_id);

    let sector_key = SectorKey::generate();
    let plaintext = b"end-to-end encrypted content";

    let sealed = encrypt_sector(plaintext, &sector_key, &aad).expect("encrypt");

    let entry = wrap_sector_key(
        &sector_key,
        &sender_kp,
        &recipient_kp.public_key(),
        &program_id,
        &sector_id,
    )
    .expect("wrap");

    let recovered_key = unwrap_sector_key(
        &entry,
        &recipient_kp,
        &sender_kp.public_key(),
        &program_id,
        &sector_id,
    )
    .expect("unwrap");

    let recovered = decrypt_sector(&sealed, &recovered_key, &aad).expect("decrypt");
    assert_eq!(recovered, plaintext);
}

#[test]
fn sector_key_debug_redacts() {
    let key = SectorKey::generate();
    let debug = format!("{:?}", key);
    assert_eq!(debug, "SectorKey([REDACTED])");
}
