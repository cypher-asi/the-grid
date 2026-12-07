//! Sector key wrapping for one recipient machine.
//!
//! Both suites use ML-KEM-1024 and XChaCha20-Poly1305 and verify the sender's
//! ML-DSA-87 signature before decapsulation. New entries use zid v3 machine
//! fingerprints, key derivation and contextual signatures. Suite 1 remains
//! supported for reading existing envelopes.

use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, OsRng, Payload};
use chacha20poly1305::{AeadCore, XChaCha20Poly1305, XNonce};
use grid_core::{ProgramId, SectorId};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha512;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;
use zid::{
    EncapBundle, Fingerprint, MachineKeyPair, MachinePublicKey, SharedSecret, Signature,
    ML_DSA_87_SIGNATURE_LEN, ML_KEM_1024_CIPHERTEXT_LEN,
};

use crate::{CryptoError, SectorKey};

/// Envelope suite 1: ML-KEM-1024 + ML-DSA-87 + HKDF-SHA-512 +
/// XChaCha20-Poly1305.
pub const ENVELOPE_SUITE_V2: u8 = 1;
/// Envelope suite 2: zid v3 fingerprints, KEM key derivation and contextual signatures.
pub const ENVELOPE_SUITE_V3: u8 = 2;

const PURPOSE: &str = "grid-sector-key-wrap";

mod fingerprint_bytes {
    use serde::{Deserializer, Serializer};
    use zid::Fingerprint;

    pub fn serialize<S: Serializer>(fp: &Fingerprint, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(fp.as_bytes())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Fingerprint, D::Error> {
        let bytes: serde_bytes::ByteBuf = serde_bytes::deserialize(deserializer)?;
        Fingerprint::from_bytes(&bytes).map_err(serde::de::Error::custom)
    }
}

/// HKDF salt for the wrap key.
const WRAP_SALT: &[u8] = b"grid:sector-key-wrap:v2";
/// Domain separation label of the signed envelope message.
const SIGN_LABEL: &[u8] = b"grid:key-envelope:v2";

const NONCE_LEN: usize = 24;
const KEY_LEN: usize = 32;
const TAG_LEN: usize = 16;
/// `nonce (24) || encrypted key (32) || tag (16)`.
const WRAPPED_KEY_LEN: usize = NONCE_LEN + KEY_LEN + TAG_LEN;
/// Encoded [`EncapBundle`]: `alg_id (1) || ML-KEM-1024 ciphertext (1568)`.
const KEM_CIPHERTEXT_LEN: usize = 1 + ML_KEM_1024_CIPHERTEXT_LEN;
/// Encoded [`Signature`]: `alg_id (1) || ML-DSA-87 signature (4627)`.
const SIGNATURE_LEN: usize = 1 + ML_DSA_87_SIGNATURE_LEN;

/// A single recipient entry within a key envelope.
///
/// Carries the sector key wrapped for one recipient machine, the
/// fingerprints of the recipient and sender machine keys, and the sender's
/// ML-DSA-87 signature over the entry and its program/sector context.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyEnvelopeEntry {
    /// Envelope suite id (1 for legacy reads, 2 for new entries).
    pub suite: u8,
    /// Fingerprint of the recipient machine key.
    #[serde(with = "fingerprint_bytes")]
    pub recipient: Fingerprint,
    /// Fingerprint of the sender machine key.
    #[serde(with = "fingerprint_bytes")]
    pub sender: Fingerprint,
    /// Encoded [`EncapBundle`] (ML-KEM-1024 ciphertext to the recipient).
    #[serde(with = "serde_bytes")]
    pub kem_ciphertext: Vec<u8>,
    /// `nonce (24) || encrypted sector key (32) || tag (16)`.
    #[serde(with = "serde_bytes")]
    pub wrapped_key: Vec<u8>,
    /// Encoded [`Signature`] (ML-DSA-87) by the sender.
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

impl KeyEnvelopeEntry {
    /// Fingerprint of the recipient machine key.
    pub fn recipient_fingerprint(&self) -> Fingerprint {
        self.recipient
    }

    /// Fingerprint of the sender machine key.
    pub fn sender_fingerprint(&self) -> Fingerprint {
        self.sender
    }
}

impl fmt::Debug for KeyEnvelopeEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyEnvelopeEntry")
            .field("suite", &self.suite)
            .field("recipient", &self.recipient_fingerprint())
            .field("sender", &self.sender_fingerprint())
            .field("kem_ciphertext_len", &self.kem_ciphertext.len())
            .field("wrapped_key_len", &self.wrapped_key.len())
            .field("signature_len", &self.signature.len())
            .finish()
    }
}

/// Derive the wrap key: HKDF-SHA-512 with salt `grid:sector-key-wrap:v2`
/// and info `program_id || sector_id || recipient || sender || kem_ciphertext`.
///
/// `sector_id` is the only field whose length is not fixed by the suite
/// (`kem_ciphertext` is length-checked before use), so the info is injective.
fn derive_wrap_key(
    shared_secret: &SharedSecret,
    program_id: &ProgramId,
    sector_id: &SectorId,
    recipient: &Fingerprint,
    sender: &Fingerprint,
    kem_ciphertext: &[u8],
) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    let hk = Hkdf::<Sha512>::new(Some(WRAP_SALT), shared_secret.expose_raw());
    let sector = sector_id.as_bytes();
    let mut info = Vec::with_capacity(32 + sector.len() + 32 + 32 + kem_ciphertext.len());
    info.extend_from_slice(program_id.as_bytes());
    info.extend_from_slice(sector);
    info.extend_from_slice(recipient.as_bytes());
    info.extend_from_slice(sender.as_bytes());
    info.extend_from_slice(kem_ciphertext);

    let mut wrap_key = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(&info, &mut wrap_key[..])
        .map_err(|_| CryptoError::HkdfExpandFailed)?;
    Ok(wrap_key)
}

/// AEAD associated data: `suite || program_id || sector_id || recipient || sender`.
///
/// `sector_id` is the only variable-length field, so the encoding is injective.
fn wrap_aad(
    suite: u8,
    program_id: &ProgramId,
    sector_id: &SectorId,
    recipient: &Fingerprint,
    sender: &Fingerprint,
) -> Vec<u8> {
    let sector = sector_id.as_bytes();
    let mut aad = Vec::with_capacity(1 + 32 + sector.len() + 32 + 32);
    aad.push(suite);
    aad.extend_from_slice(program_id.as_bytes());
    aad.extend_from_slice(sector);
    aad.extend_from_slice(recipient.as_bytes());
    aad.extend_from_slice(sender.as_bytes());
    aad
}

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// The message the sender signs:
/// `"grid:key-envelope:v2" || suite || program_id || len||sector_id ||
/// recipient || sender || len||kem_ciphertext || len||wrapped_key`,
/// with lengths as u64 big-endian.
fn signed_message(
    suite: u8,
    program_id: &ProgramId,
    sector_id: &SectorId,
    recipient: &Fingerprint,
    sender: &Fingerprint,
    kem_ciphertext: &[u8],
    wrapped_key: &[u8],
) -> Vec<u8> {
    let sector = sector_id.as_bytes();
    let mut msg = Vec::with_capacity(
        SIGN_LABEL.len()
            + 1
            + 32
            + 3 * 8
            + sector.len()
            + 64
            + kem_ciphertext.len()
            + wrapped_key.len(),
    );
    msg.extend_from_slice(SIGN_LABEL);
    msg.push(suite);
    msg.extend_from_slice(program_id.as_bytes());
    push_len_prefixed(&mut msg, sector);
    msg.extend_from_slice(recipient.as_bytes());
    msg.extend_from_slice(sender.as_bytes());
    push_len_prefixed(&mut msg, kem_ciphertext);
    push_len_prefixed(&mut msg, wrapped_key);
    msg
}

/// Wrap a [`SectorKey`] for a recipient machine (suite [`ENVELOPE_SUITE_V3`]).
///
/// 1. Encapsulates a fresh ML-KEM-1024 shared secret to `recipient_public`.
/// 2. Derives a wrap key bound to the purpose, recipient public key and KEM bundle.
/// 3. Encrypts the sector key with XChaCha20-Poly1305 (random nonce, AAD
///    `suite || program_id || sector_id || recipient || sender`).
/// 4. Signs the entry and its context with the sender's ML-DSA-87 key.
pub fn wrap_sector_key(
    sector_key: &SectorKey,
    sender: &MachineKeyPair,
    recipient_public: &MachinePublicKey,
    program_id: &ProgramId,
    sector_id: &SectorId,
) -> Result<KeyEnvelopeEntry, CryptoError> {
    let suite = ENVELOPE_SUITE_V3;
    let recipient = recipient_public.fingerprint();
    let sender_fp = sender.public_key().fingerprint();

    let (shared_secret, bundle) = recipient_public.encapsulate()?;
    let kem_ciphertext = bundle.to_bytes();
    let wrap_key = shared_secret.derive_key::<KEY_LEN>(PURPOSE, recipient_public, &bundle)?;
    drop(shared_secret);

    let cipher = XChaCha20Poly1305::new((&*wrap_key).into());
    drop(wrap_key);
    let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);
    let aad = wrap_aad(suite, program_id, sector_id, &recipient, &sender_fp);
    let encrypted = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: sector_key.as_bytes(),
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    let mut wrapped_key = Vec::with_capacity(WRAPPED_KEY_LEN);
    wrapped_key.extend_from_slice(&nonce);
    wrapped_key.extend_from_slice(&encrypted);

    let msg = signed_message(
        suite,
        program_id,
        sector_id,
        &recipient,
        &sender_fp,
        &kem_ciphertext,
        &wrapped_key,
    );
    let signature = sender
        .sign(&zid::SigningContext::machine(PURPOSE)?, &msg)?
        .to_bytes();

    Ok(KeyEnvelopeEntry {
        suite,
        recipient,
        sender: sender_fp,
        kem_ciphertext,
        wrapped_key,
        signature,
    })
}

/// Unwrap a [`SectorKey`] from a [`KeyEnvelopeEntry`].
///
/// Checks, in order and failing closed: the suite; that the entry names
/// `recipient` and `sender_public` (constant-time fingerprint comparison);
/// the field lengths; and the sender's signature over the entry and the
/// given program/sector. Only then is the KEM ciphertext decapsulated, the
/// wrap key derived and the sector key decrypted.
pub fn unwrap_sector_key(
    entry: &KeyEnvelopeEntry,
    recipient: &MachineKeyPair,
    sender_public: &MachinePublicKey,
    program_id: &ProgramId,
    sector_id: &SectorId,
) -> Result<SectorKey, CryptoError> {
    let recipient_public = recipient.public_key();
    let (expected_recipient, expected_sender) = match entry.suite {
        ENVELOPE_SUITE_V2 => (
            recipient_public.fingerprint_v2(),
            sender_public.fingerprint_v2(),
        ),
        ENVELOPE_SUITE_V3 => (recipient_public.fingerprint(), sender_public.fingerprint()),
        other => return Err(CryptoError::UnsupportedSuite(other)),
    };
    let keys_match =
        entry.recipient.ct_eq(&expected_recipient) & entry.sender.ct_eq(&expected_sender);
    if !bool::from(keys_match) {
        return Err(CryptoError::EnvelopeKeyMismatch);
    }

    if entry.kem_ciphertext.len() != KEM_CIPHERTEXT_LEN {
        return Err(CryptoError::MalformedEnvelope("kem_ciphertext length"));
    }
    if entry.wrapped_key.len() != WRAPPED_KEY_LEN {
        return Err(CryptoError::MalformedEnvelope("wrapped_key length"));
    }
    if entry.signature.len() != SIGNATURE_LEN {
        return Err(CryptoError::MalformedEnvelope("signature length"));
    }

    let signature = Signature::from_bytes(&entry.signature)
        .map_err(|_| CryptoError::EnvelopeSignatureInvalid)?;
    let msg = signed_message(
        entry.suite,
        program_id,
        sector_id,
        &entry.recipient,
        &entry.sender,
        &entry.kem_ciphertext,
        &entry.wrapped_key,
    );
    match entry.suite {
        ENVELOPE_SUITE_V2 => sender_public.verify_legacy(&msg, &signature),
        ENVELOPE_SUITE_V3 => {
            sender_public.verify(&zid::SigningContext::machine(PURPOSE)?, &msg, &signature)
        }
        other => return Err(CryptoError::UnsupportedSuite(other)),
    }
    .map_err(|_| CryptoError::EnvelopeSignatureInvalid)?;

    let bundle = EncapBundle::from_bytes(&entry.kem_ciphertext)
        .map_err(|_| CryptoError::MalformedEnvelope("kem_ciphertext encoding"))?;
    let shared_secret = recipient.decapsulate(&bundle)?;
    let wrap_key = match entry.suite {
        ENVELOPE_SUITE_V2 => derive_wrap_key(
            &shared_secret,
            program_id,
            sector_id,
            &entry.recipient,
            &entry.sender,
            &entry.kem_ciphertext,
        )?,
        ENVELOPE_SUITE_V3 => shared_secret.derive_key(PURPOSE, &recipient_public, &bundle)?,
        other => return Err(CryptoError::UnsupportedSuite(other)),
    };
    drop(shared_secret);

    let cipher = XChaCha20Poly1305::new((&*wrap_key).into());
    drop(wrap_key);
    let (nonce, ct) = entry.wrapped_key.split_at(NONCE_LEN);
    let aad = wrap_aad(
        entry.suite,
        program_id,
        sector_id,
        &entry.recipient,
        &entry.sender,
    );
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad: &aad })
            .map_err(|_| CryptoError::DecryptionFailed)?,
    );
    if plaintext.len() != KEY_LEN {
        return Err(CryptoError::MalformedEnvelope("wrapped key length"));
    }
    let mut key_bytes = Zeroizing::new([0u8; KEY_LEN]);
    key_bytes.copy_from_slice(&plaintext);
    Ok(SectorKey::from_bytes(*key_bytes))
}
