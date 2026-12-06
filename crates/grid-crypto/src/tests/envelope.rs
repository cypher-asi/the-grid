use grid_core::{decode_canonical, encode_canonical, ProgramDescriptor, ProgramId, SectorId};
use zid::{EncapBundle, MachineKeyPair, Signature};

use super::{make_keypair, test_aad};
use crate::{
    decrypt_sector, encrypt_sector, unwrap_sector_key, wrap_sector_key, CryptoError,
    KeyEnvelopeEntry, SectorKey, ENVELOPE_SUITE_V2,
};

struct Fixture {
    sender: MachineKeyPair,
    recipient: MachineKeyPair,
    sector_key: SectorKey,
    program_id: ProgramId,
    sector_id: SectorId,
    entry: KeyEnvelopeEntry,
}

impl Fixture {
    fn new() -> Self {
        let sender = make_keypair(1);
        let recipient = make_keypair(2);
        let sector_key = SectorKey::generate();
        let program_id = ProgramId::from([0xAA; 32]);
        let sector_id = SectorId::from_bytes(vec![0xBB; 16]);
        let entry = wrap_sector_key(
            &sector_key,
            &sender,
            &recipient.public_key(),
            &program_id,
            &sector_id,
        )
        .expect("wrap");
        Self {
            sender,
            recipient,
            sector_key,
            program_id,
            sector_id,
            entry,
        }
    }

    /// Unwrap `entry` with the fixture's keys and context.
    fn unwrap(&self, entry: &KeyEnvelopeEntry) -> Result<SectorKey, CryptoError> {
        unwrap_sector_key(
            entry,
            &self.recipient,
            &self.sender.public_key(),
            &self.program_id,
            &self.sector_id,
        )
    }
}

#[test]
fn wrap_unwrap_round_trip() {
    let f = Fixture::new();
    let recovered = f.unwrap(&f.entry).expect("unwrap");
    assert_eq!(recovered.as_bytes(), f.sector_key.as_bytes());
}

#[test]
fn entry_fields_have_suite_layout() {
    let f = Fixture::new();
    let entry = &f.entry;
    assert_eq!(entry.suite, ENVELOPE_SUITE_V2);
    assert_eq!(
        &entry.recipient,
        f.recipient.public_key().fingerprint().as_bytes()
    );
    assert_eq!(
        &entry.sender,
        f.sender.public_key().fingerprint().as_bytes()
    );
    assert_eq!(
        entry.kem_ciphertext.len(),
        EncapBundle::ML_KEM_1024_ENCODED_LEN
    );
    assert_eq!(entry.wrapped_key.len(), 24 + 32 + 16);
    assert_eq!(entry.signature.len(), Signature::ML_DSA_87_ENCODED_LEN);
}

#[test]
fn wrapping_twice_gives_different_entries() {
    let f = Fixture::new();
    let again = wrap_sector_key(
        &f.sector_key,
        &f.sender,
        &f.recipient.public_key(),
        &f.program_id,
        &f.sector_id,
    )
    .expect("wrap");
    assert_ne!(again.kem_ciphertext, f.entry.kem_ciphertext);
    assert_ne!(again.wrapped_key, f.entry.wrapped_key);
    assert_eq!(
        f.unwrap(&again).expect("unwrap").as_bytes(),
        f.sector_key.as_bytes()
    );
}

type Tamper = fn(&mut KeyEnvelopeEntry);
type Expect = fn(&CryptoError) -> bool;

#[test]
fn tampering_with_any_field_is_rejected() {
    let f = Fixture::new();
    let cases: &[(&str, Tamper, Expect)] = &[
        (
            "suite",
            |e| e.suite = 2,
            |err| matches!(err, CryptoError::UnsupportedSuite(2)),
        ),
        (
            "recipient",
            |e| e.recipient[0] ^= 1,
            |err| matches!(err, CryptoError::EnvelopeKeyMismatch),
        ),
        (
            "sender",
            |e| e.sender[31] ^= 1,
            |err| matches!(err, CryptoError::EnvelopeKeyMismatch),
        ),
        (
            "kem_ciphertext body",
            |e| e.kem_ciphertext[100] ^= 1,
            |err| matches!(err, CryptoError::EnvelopeSignatureInvalid),
        ),
        (
            "kem_ciphertext algorithm tag",
            |e| e.kem_ciphertext[0] ^= 0x80,
            |err| matches!(err, CryptoError::MalformedEnvelope(_)),
        ),
        (
            "kem_ciphertext truncated",
            |e| {
                e.kem_ciphertext.pop();
            },
            |err| matches!(err, CryptoError::MalformedEnvelope(_)),
        ),
        (
            "wrapped_key nonce",
            |e| e.wrapped_key[0] ^= 1,
            |err| matches!(err, CryptoError::EnvelopeSignatureInvalid),
        ),
        (
            "wrapped_key tag",
            |e| e.wrapped_key[71] ^= 1,
            |err| matches!(err, CryptoError::EnvelopeSignatureInvalid),
        ),
        (
            "wrapped_key extended",
            |e| e.wrapped_key.push(0),
            |err| matches!(err, CryptoError::MalformedEnvelope(_)),
        ),
        (
            "signature body",
            |e| e.signature[500] ^= 1,
            |err| matches!(err, CryptoError::EnvelopeSignatureInvalid),
        ),
        (
            "signature algorithm tag",
            |e| e.signature[0] ^= 0x80,
            |err| matches!(err, CryptoError::EnvelopeSignatureInvalid),
        ),
        (
            "signature empty",
            |e| e.signature.clear(),
            |err| matches!(err, CryptoError::EnvelopeSignatureInvalid),
        ),
    ];
    for (name, tamper, expected) in cases {
        let mut entry = f.entry.clone();
        tamper(&mut entry);
        let err = f.unwrap(&entry).expect_err(name);
        assert!(expected(&err), "{name}: unexpected error {err:?}");
    }
}

#[test]
fn wrong_sender_public_key_rejected() {
    let f = Fixture::new();
    let other = make_keypair(3);
    let err = unwrap_sector_key(
        &f.entry,
        &f.recipient,
        &other.public_key(),
        &f.program_id,
        &f.sector_id,
    )
    .expect_err("wrong sender");
    assert!(matches!(err, CryptoError::EnvelopeKeyMismatch), "{err:?}");
}

#[test]
fn forged_sender_fingerprint_rejected() {
    // An attacker wraps a key of their choosing, claims to be the sender and
    // signs with their own key.
    let f = Fixture::new();
    let attacker = make_keypair(4);
    let mut forged = wrap_sector_key(
        &SectorKey::generate(),
        &attacker,
        &f.recipient.public_key(),
        &f.program_id,
        &f.sector_id,
    )
    .expect("wrap");
    forged.sender = f.entry.sender;
    forged.signature = attacker
        .sign(&forged.signable_bytes(&f.program_id, &f.sector_id))
        .expect("sign")
        .to_bytes();
    let err = f.unwrap(&forged).expect_err("forged sender");
    assert!(
        matches!(err, CryptoError::EnvelopeSignatureInvalid),
        "{err:?}"
    );
}

#[test]
fn wrong_recipient_keypair_rejected() {
    let f = Fixture::new();
    let other = make_keypair(3);
    let err = unwrap_sector_key(
        &f.entry,
        &other,
        &f.sender.public_key(),
        &f.program_id,
        &f.sector_id,
    )
    .expect_err("wrong recipient");
    assert!(matches!(err, CryptoError::EnvelopeKeyMismatch), "{err:?}");
}

#[test]
fn entry_redirected_to_another_recipient_rejected() {
    let f = Fixture::new();
    let other = make_keypair(3);
    let mut redirected = f.entry.clone();
    redirected.recipient = *other.public_key().fingerprint().as_bytes();
    let err = unwrap_sector_key(
        &redirected,
        &other,
        &f.sender.public_key(),
        &f.program_id,
        &f.sector_id,
    )
    .expect_err("redirected");
    assert!(
        matches!(err, CryptoError::EnvelopeSignatureInvalid),
        "{err:?}"
    );
}

#[test]
fn wrong_program_or_sector_id_rejected() {
    let f = Fixture::new();
    let contexts = [
        (ProgramId::from([0xAB; 32]), f.sector_id.clone()),
        (f.program_id, SectorId::from_bytes(vec![0xBB; 15])),
        (f.program_id, SectorId::from_bytes(vec![0xBC; 16])),
    ];
    for (program_id, sector_id) in contexts {
        let err = unwrap_sector_key(
            &f.entry,
            &f.recipient,
            &f.sender.public_key(),
            &program_id,
            &sector_id,
        )
        .expect_err("wrong context");
        assert!(
            matches!(err, CryptoError::EnvelopeSignatureInvalid),
            "{err:?}"
        );
    }
}

#[test]
fn entry_cbor_round_trip() {
    let f = Fixture::new();
    let encoded = encode_canonical(&f.entry).expect("encode");
    // Byte fields are CBOR byte strings, not arrays of integers.
    let payload = f.entry.kem_ciphertext.len() + f.entry.wrapped_key.len() + 64;
    assert!(encoded.len() < payload + f.entry.signature.len() + 128);

    let decoded: KeyEnvelopeEntry = decode_canonical(&encoded).expect("decode");
    assert_eq!(decoded, f.entry);
    let recovered = f.unwrap(&decoded).expect("unwrap decoded");
    assert_eq!(recovered.as_bytes(), f.sector_key.as_bytes());
}

#[test]
fn entry_debug_is_a_summary() {
    let f = Fixture::new();
    let debug = format!("{:?}", f.entry);
    assert!(debug.contains("signature_len"));
    assert!(debug.len() < 512, "{debug}");
}

#[test]
fn full_encrypt_wrap_unwrap_decrypt() {
    let sender = make_keypair(5);
    let recipient = make_keypair(6);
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
        &sender,
        &recipient.public_key(),
        &program_id,
        &sector_id,
    )
    .expect("wrap");
    let recovered_key = unwrap_sector_key(
        &entry,
        &recipient,
        &sender.public_key(),
        &program_id,
        &sector_id,
    )
    .expect("unwrap");

    let recovered = decrypt_sector(&sealed, &recovered_key, &aad).expect("decrypt");
    assert_eq!(recovered, plaintext);
}
