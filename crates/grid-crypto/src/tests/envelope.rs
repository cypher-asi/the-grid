use grid_core::{decode_canonical, encode_canonical, ProgramId, SectorId};
use zid::MachineKeyPair;

use super::make_keypair;
use crate::{
    unwrap_sector_key, wrap_sector_key, CryptoError, KeyEnvelopeEntry, SectorKey, ENVELOPE_SUITE_V2,
};

struct Fixture {
    sender: MachineKeyPair,
    recipient: MachineKeyPair,
    program_id: ProgramId,
    sector_id: SectorId,
    key: SectorKey,
    entry: KeyEnvelopeEntry,
}

fn fixture() -> Fixture {
    let sender = make_keypair(1);
    let recipient = make_keypair(2);
    let program_id = ProgramId::from([0xAA; 32]);
    let sector_id = SectorId::from_bytes(vec![0xBB; 16]);
    let key = SectorKey::generate();
    let entry = wrap_sector_key(
        &key,
        &sender,
        &recipient.public_key(),
        &program_id,
        &sector_id,
    )
    .expect("wrap");
    Fixture {
        sender,
        recipient,
        program_id,
        sector_id,
        key,
        entry,
    }
}

impl Fixture {
    fn unwrap(&self, entry: &KeyEnvelopeEntry) -> Result<SectorKey, CryptoError> {
        unwrap_sector_key(
            entry,
            &self.recipient,
            &self.sender.public_key(),
            &self.program_id,
            &self.sector_id,
        )
    }

    fn unwrap_tampered(&self, tamper: impl FnOnce(&mut KeyEnvelopeEntry)) -> CryptoError {
        let mut entry = self.entry.clone();
        tamper(&mut entry);
        match self.unwrap(&entry) {
            Ok(_) => panic!("tampered envelope was accepted"),
            Err(e) => e,
        }
    }
}

#[test]
fn round_trip() {
    let f = fixture();
    assert_eq!(f.entry.suite, crate::wrap::ENVELOPE_SUITE_V3);
    assert_eq!(
        f.entry.recipient_fingerprint(),
        f.recipient.public_key().fingerprint()
    );
    assert_eq!(
        f.entry.sender_fingerprint(),
        f.sender.public_key().fingerprint()
    );
    assert_eq!(
        f.entry.kem_ciphertext.len(),
        1 + zid::ML_KEM_1024_CIPHERTEXT_LEN
    );
    assert_eq!(f.entry.wrapped_key.len(), 24 + 32 + 16);
    assert_eq!(f.entry.signature.len(), 1 + zid::ML_DSA_87_SIGNATURE_LEN);

    let recovered = f.unwrap(&f.entry).expect("unwrap");
    assert_eq!(recovered.as_bytes(), f.key.as_bytes());
}

#[test]
fn wrapping_is_randomized() {
    let f = fixture();
    let again = wrap_sector_key(
        &f.key,
        &f.sender,
        &f.recipient.public_key(),
        &f.program_id,
        &f.sector_id,
    )
    .expect("wrap");
    assert_ne!(again.kem_ciphertext, f.entry.kem_ciphertext);
    assert_ne!(again.wrapped_key, f.entry.wrapped_key);
    let recovered = f.unwrap(&again).expect("unwrap");
    assert_eq!(recovered.as_bytes(), f.key.as_bytes());
}

#[test]
fn tampered_suite_rejected() {
    let f = fixture();
    let err = f.unwrap_tampered(|e| e.suite = ENVELOPE_SUITE_V2);
    assert!(matches!(err, CryptoError::EnvelopeKeyMismatch), "{err:?}");
    // Even replacing both fingerprints with valid legacy fingerprints cannot
    // make a suite 2 signature authenticate a legacy entry.
    let err = f.unwrap_tampered(|e| {
        e.suite = ENVELOPE_SUITE_V2;
        e.recipient = f.recipient.public_key().fingerprint_v2();
        e.sender = f.sender.public_key().fingerprint_v2();
    });
    assert!(
        matches!(err, CryptoError::EnvelopeSignatureInvalid),
        "{err:?}"
    );
    let err = f.unwrap_tampered(|e| e.suite = 0);
    assert!(matches!(err, CryptoError::UnsupportedSuite(0)), "{err:?}");
}

#[test]
fn tampered_recipient_rejected() {
    let f = fixture();
    let err = f.unwrap_tampered(|e| e.recipient = e.sender);
    assert!(matches!(err, CryptoError::EnvelopeKeyMismatch), "{err:?}");
}

#[test]
fn tampered_sender_rejected() {
    let f = fixture();
    let err = f.unwrap_tampered(|e| e.sender = e.recipient);
    assert!(matches!(err, CryptoError::EnvelopeKeyMismatch), "{err:?}");
}

#[test]
fn tampered_kem_ciphertext_rejected() {
    let f = fixture();
    let err = f.unwrap_tampered(|e| e.kem_ciphertext[100] ^= 0x01);
    assert!(
        matches!(err, CryptoError::EnvelopeSignatureInvalid),
        "{err:?}"
    );
    let err = f.unwrap_tampered(|e| e.kem_ciphertext[0] = 2);
    assert!(
        matches!(err, CryptoError::EnvelopeSignatureInvalid),
        "{err:?}"
    );
    let err = f.unwrap_tampered(|e| {
        e.kem_ciphertext.pop();
    });
    assert!(matches!(err, CryptoError::MalformedEnvelope(_)), "{err:?}");
}

#[test]
fn tampered_wrapped_key_rejected() {
    let f = fixture();
    for idx in [0, 30, 71] {
        let err = f.unwrap_tampered(|e| e.wrapped_key[idx] ^= 0x01);
        assert!(
            matches!(err, CryptoError::EnvelopeSignatureInvalid),
            "{err:?}"
        );
    }
    let err = f.unwrap_tampered(|e| e.wrapped_key.push(0));
    assert!(matches!(err, CryptoError::MalformedEnvelope(_)), "{err:?}");
}

#[test]
fn tampered_signature_rejected() {
    let f = fixture();
    for idx in [1, 2000, 4627] {
        let err = f.unwrap_tampered(|e| e.signature[idx] ^= 0x01);
        assert!(
            matches!(err, CryptoError::EnvelopeSignatureInvalid),
            "{err:?}"
        );
    }
    let err = f.unwrap_tampered(|e| e.signature[0] = 9);
    assert!(
        matches!(err, CryptoError::EnvelopeSignatureInvalid),
        "{err:?}"
    );
    let err = f.unwrap_tampered(|e| e.signature.truncate(100));
    assert!(matches!(err, CryptoError::MalformedEnvelope(_)), "{err:?}");
}

#[test]
fn wrong_sender_public_key_rejected() {
    let f = fixture();
    let other = make_keypair(3);
    let err = unwrap_sector_key(
        &f.entry,
        &f.recipient,
        &other.public_key(),
        &f.program_id,
        &f.sector_id,
    )
    .expect_err("must fail");
    assert!(matches!(err, CryptoError::EnvelopeKeyMismatch), "{err:?}");
}

#[test]
fn forged_sender_rejected() {
    // An attacker wraps for the recipient with its own key but claims to be
    // the real sender: the signature does not verify under the sender's key.
    let f = fixture();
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
    let err = f.unwrap(&forged).expect_err("must fail");
    assert!(
        matches!(err, CryptoError::EnvelopeSignatureInvalid),
        "{err:?}"
    );
}

#[test]
fn wrong_recipient_keypair_rejected() {
    let f = fixture();
    let other = make_keypair(3);
    let err = unwrap_sector_key(
        &f.entry,
        &other,
        &f.sender.public_key(),
        &f.program_id,
        &f.sector_id,
    )
    .expect_err("must fail");
    assert!(matches!(err, CryptoError::EnvelopeKeyMismatch), "{err:?}");
}

#[test]
fn wrong_program_rejected() {
    let f = fixture();
    let err = unwrap_sector_key(
        &f.entry,
        &f.recipient,
        &f.sender.public_key(),
        &ProgramId::from([0xAB; 32]),
        &f.sector_id,
    )
    .expect_err("must fail");
    assert!(
        matches!(err, CryptoError::EnvelopeSignatureInvalid),
        "{err:?}"
    );
}

#[test]
fn wrong_sector_rejected() {
    let f = fixture();
    for sector in [vec![0x00; 16], vec![0xBB; 15], vec![0xBB; 17]] {
        let err = unwrap_sector_key(
            &f.entry,
            &f.recipient,
            &f.sender.public_key(),
            &f.program_id,
            &SectorId::from_bytes(sector),
        )
        .expect_err("must fail");
        assert!(
            matches!(err, CryptoError::EnvelopeSignatureInvalid),
            "{err:?}"
        );
    }
}

#[test]
fn cbor_round_trip() {
    let f = fixture();
    let encoded = encode_canonical(&f.entry).expect("encode");
    let decoded: KeyEnvelopeEntry = decode_canonical(&encoded).expect("decode");
    assert_eq!(decoded, f.entry);
    let recovered = f.unwrap(&decoded).expect("unwrap decoded");
    assert_eq!(recovered.as_bytes(), f.key.as_bytes());

    let mut trailing = encoded;
    trailing.push(0);
    assert!(decode_canonical::<KeyEnvelopeEntry>(&trailing).is_err());
}

#[test]
fn debug_shows_fingerprints_and_lengths_only() {
    let f = fixture();
    let dbg = format!("{:?}", f.entry);
    assert!(dbg.contains("KeyEnvelopeEntry"));
    assert!(dbg.contains(&f.entry.recipient_fingerprint().to_did()));
    assert!(dbg.contains(&f.entry.sender_fingerprint().to_did()));
    assert!(dbg.contains("wrapped_key_len: 72"));
    assert!(!dbg.contains('['), "no raw byte arrays: {dbg}");
}

#[test]
fn error_messages() {
    assert_eq!(
        CryptoError::UnsupportedSuite(7).to_string(),
        "unsupported key envelope suite 7"
    );
    let zid_err: CryptoError = zid::CryptoError::SignatureVerifyFailed.into();
    assert!(zid_err.to_string().starts_with("zid: "));
}
