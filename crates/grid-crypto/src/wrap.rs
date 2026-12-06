//! Sector key envelopes: ML-KEM-1024 key transport plus an ML-DSA-87
//! signature per entry.
//!
//! Suite [`ENVELOPE_SUITE_V2`] (id 1) is ML-KEM-1024 + ML-DSA-87 +
//! HKDF-SHA-512 + XChaCha20-Poly1305:
//!
//! 1. The sender encapsulates a fresh shared secret to the recipient's
//!    ML-KEM-1024 key.
//! 2. The wrap key is `HKDF-SHA-512(salt = "grid:sector-key-wrap:v2",
//!    ikm = shared secret, info = program_id || sector_id || recipient ||
//!    sender || kem_ciphertext)`.
//! 3. The sector key is sealed with XChaCha20-Poly1305 under a random nonce
//!    and AAD `suite || program_id || sector_id || recipient || sender`.
//! 4. The sender signs [`KeyEnvelopeEntry::signable_bytes`] with ML-DSA-87.
//!    ML-KEM gives no sender authentication, so the signature is what tells
//!    the recipient who wrapped the key.
//!
//! Invariants: unwrapping checks the suite, then both fingerprints, then the
//! signature, and only then decapsulates. Every failure is an error; no
//! partial result is returned. The wrap key and the decrypted key bytes are
//! zeroized after use.
//!
//! The concatenations in steps 2 and 3 are unambiguous because every part
//! except `sector_id` has a fixed length for the suite (the KEM ciphertext
//! length is checked when it is decoded).

use chacha20poly1305::aead::{Aead, KeyInit, OsRng, Payload};
use chacha20poly1305::{AeadCore, XChaCha20Poly1305, XNonce};
use grid_core::{ProgramId, SectorId};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha512;
use zeroize::Zeroizing;
use zid::{EncapBundle, Fingerprint, MachineKeyPair, MachinePublicKey, Signature};

use crate::{CryptoError, SectorKey};

/// Envelope suite: ML-KEM-1024 + ML-DSA-87 + HKDF-SHA-512 +
/// XChaCha20-Poly1305.
pub const ENVELOPE_SUITE_V2: u8 = 1;

const WRAP_SALT: &[u8] = b"grid:sector-key-wrap:v2";
const SIGNATURE_DOMAIN: &[u8] = b"grid:key-envelope:v2";
const NONCE_LEN: usize = 24;
const KEY_LEN: usize = 32;
const TAG_LEN: usize = 16;
/// `nonce (24) || encrypted key (32) || tag (16)`.
const WRAPPED_KEY_LEN: usize = NONCE_LEN + KEY_LEN + TAG_LEN;

/// One recipient's copy of a sector key.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyEnvelopeEntry {
    /// Envelope suite id; only [`ENVELOPE_SUITE_V2`] is accepted.
    pub suite: u8,
    /// Fingerprint of the recipient's machine key.
    #[serde(with = "serde_bytes")]
    pub recipient: [u8; 32],
    /// Fingerprint of the sender's machine key.
    #[serde(with = "serde_bytes")]
    pub sender: [u8; 32],
    /// Encoded [`EncapBundle`] (ML-KEM-1024 ciphertext with algorithm tag).
    #[serde(with = "serde_bytes")]
    pub kem_ciphertext: Vec<u8>,
    /// `nonce (24) || encrypted sector key (32) || tag (16)`.
    #[serde(with = "serde_bytes")]
    pub wrapped_key: Vec<u8>,
    /// Encoded [`Signature`] by the sender over [`Self::signable_bytes`].
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

impl KeyEnvelopeEntry {
    /// The recipient's fingerprint.
    pub fn recipient_fingerprint(&self) -> Fingerprint {
        Fingerprint::from_bytes(self.recipient)
    }

    /// The sender's fingerprint.
    pub fn sender_fingerprint(&self) -> Fingerprint {
        Fingerprint::from_bytes(self.sender)
    }

    /// The message the sender signs:
    /// `"grid:key-envelope:v2" || suite || program_id || len(sector_id) ||
    /// sector_id || recipient || sender || len(kem_ciphertext) ||
    /// kem_ciphertext || len(wrapped_key) || wrapped_key`, lengths as
    /// big-endian `u64`.
    pub(crate) fn signable_bytes(&self, program_id: &ProgramId, sector_id: &SectorId) -> Vec<u8> {
        let sector = sector_id.as_bytes();
        let mut msg = Vec::with_capacity(
            SIGNATURE_DOMAIN.len()
                + 1
                + 32
                + 3 * 8
                + sector.len()
                + 64
                + self.kem_ciphertext.len()
                + self.wrapped_key.len(),
        );
        msg.extend_from_slice(SIGNATURE_DOMAIN);
        msg.push(self.suite);
        msg.extend_from_slice(program_id.as_bytes());
        push_len_prefixed(&mut msg, sector);
        msg.extend_from_slice(&self.recipient);
        msg.extend_from_slice(&self.sender);
        push_len_prefixed(&mut msg, &self.kem_ciphertext);
        push_len_prefixed(&mut msg, &self.wrapped_key);
        msg
    }

    /// AEAD associated data: `suite || program_id || sector_id || recipient
    /// || sender`.
    fn aad(&self, program_id: &ProgramId, sector_id: &SectorId) -> Vec<u8> {
        let sector = sector_id.as_bytes();
        let mut aad = Vec::with_capacity(1 + 32 + sector.len() + 64);
        aad.push(self.suite);
        aad.extend_from_slice(program_id.as_bytes());
        aad.extend_from_slice(sector);
        aad.extend_from_slice(&self.recipient);
        aad.extend_from_slice(&self.sender);
        aad
    }

    /// Derive the wrap key for this entry from the KEM shared secret.
    fn wrap_key(
        &self,
        shared_secret: &[u8; 32],
        program_id: &ProgramId,
        sector_id: &SectorId,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
        let sector = sector_id.as_bytes();
        let mut info = Vec::with_capacity(32 + sector.len() + 64 + self.kem_ciphertext.len());
        info.extend_from_slice(program_id.as_bytes());
        info.extend_from_slice(sector);
        info.extend_from_slice(&self.recipient);
        info.extend_from_slice(&self.sender);
        info.extend_from_slice(&self.kem_ciphertext);

        let hk = Hkdf::<Sha512>::new(Some(WRAP_SALT), shared_secret);
        let mut wrap_key = Zeroizing::new([0u8; KEY_LEN]);
        hk.expand(&info, wrap_key.as_mut_slice())
            .map_err(|_| CryptoError::HkdfExpandFailed)?;
        Ok(wrap_key)
    }
}

impl std::fmt::Debug for KeyEnvelopeEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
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

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    // usize -> u64 is lossless on every supported target.
    buf.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    buf.extend_from_slice(bytes);
}

/// Wrap `sector_key` for `recipient_public`, signed by `sender`.
///
/// The entry is bound to `program_id` and `sector_id`: the wrap key, the
/// AEAD associated data and the signature all cover them.
pub fn wrap_sector_key(
    sector_key: &SectorKey,
    sender: &MachineKeyPair,
    recipient_public: &MachinePublicKey,
    program_id: &ProgramId,
    sector_id: &SectorId,
) -> Result<KeyEnvelopeEntry, CryptoError> {
    let (shared_secret, bundle) = recipient_public.encapsulate()?;
    let mut entry = KeyEnvelopeEntry {
        suite: ENVELOPE_SUITE_V2,
        recipient: *recipient_public.fingerprint().as_bytes(),
        sender: *sender.public_key().fingerprint().as_bytes(),
        kem_ciphertext: bundle.to_bytes(),
        wrapped_key: Vec::new(),
        signature: Vec::new(),
    };

    let wrap_key = entry.wrap_key(shared_secret.as_bytes(), program_id, sector_id)?;
    let cipher = XChaCha20Poly1305::new((&*wrap_key).into());
    let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);
    let aad = entry.aad(program_id, sector_id);
    let sealed = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: sector_key.as_bytes(),
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    entry.wrapped_key.reserve_exact(WRAPPED_KEY_LEN);
    entry.wrapped_key.extend_from_slice(&nonce);
    entry.wrapped_key.extend_from_slice(&sealed);

    let signature = sender.sign(&entry.signable_bytes(program_id, sector_id))?;
    entry.signature = signature.to_bytes();
    Ok(entry)
}

/// Unwrap the sector key in `entry` with `recipient`, after checking that
/// `sender_public` signed it.
///
/// Checks, in order and failing closed on each: the suite, that the entry
/// names `sender_public` and `recipient` (constant-time fingerprint
/// comparison), the field lengths, and the sender's signature. Only then is
/// the KEM ciphertext decapsulated and the key decrypted.
pub fn unwrap_sector_key(
    entry: &KeyEnvelopeEntry,
    recipient: &MachineKeyPair,
    sender_public: &MachinePublicKey,
    program_id: &ProgramId,
    sector_id: &SectorId,
) -> Result<SectorKey, CryptoError> {
    if entry.suite != ENVELOPE_SUITE_V2 {
        return Err(CryptoError::UnsupportedSuite(entry.suite));
    }
    let sender_matches = entry.sender_fingerprint() == sender_public.fingerprint();
    let recipient_matches = entry.recipient_fingerprint() == recipient.public_key().fingerprint();
    if !(sender_matches & recipient_matches) {
        return Err(CryptoError::EnvelopeKeyMismatch);
    }
    let bundle = EncapBundle::from_bytes(&entry.kem_ciphertext)
        .map_err(|_| CryptoError::MalformedEnvelope("KEM ciphertext"))?;
    if entry.wrapped_key.len() != WRAPPED_KEY_LEN {
        return Err(CryptoError::MalformedEnvelope("wrapped key length"));
    }
    verify_entry_signature(entry, sender_public, program_id, sector_id)?;

    let shared_secret = recipient.decapsulate(&bundle)?;
    let wrap_key = entry.wrap_key(shared_secret.as_bytes(), program_id, sector_id)?;
    open_wrapped_key(entry, &wrap_key, program_id, sector_id)
}

fn verify_entry_signature(
    entry: &KeyEnvelopeEntry,
    sender_public: &MachinePublicKey,
    program_id: &ProgramId,
    sector_id: &SectorId,
) -> Result<(), CryptoError> {
    let signature = Signature::from_bytes(&entry.signature)
        .map_err(|_| CryptoError::EnvelopeSignatureInvalid)?;
    sender_public
        .verify(&entry.signable_bytes(program_id, sector_id), &signature)
        .map_err(|_| CryptoError::EnvelopeSignatureInvalid)
}

fn open_wrapped_key(
    entry: &KeyEnvelopeEntry,
    wrap_key: &[u8; KEY_LEN],
    program_id: &ProgramId,
    sector_id: &SectorId,
) -> Result<SectorKey, CryptoError> {
    if entry.wrapped_key.len() != WRAPPED_KEY_LEN {
        return Err(CryptoError::MalformedEnvelope("wrapped key length"));
    }
    // The length check above guarantees a 24-byte nonce for `from_slice`.
    let (nonce, sealed) = entry.wrapped_key.split_at(NONCE_LEN);
    let cipher = XChaCha20Poly1305::new(wrap_key.into());
    let aad = entry.aad(program_id, sector_id);
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: sealed,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::DecryptionFailed)?,
    );
    let mut key_bytes = Zeroizing::new([0u8; KEY_LEN]);
    if plaintext.len() != KEY_LEN {
        return Err(CryptoError::MalformedEnvelope("sector key length"));
    }
    key_bytes.copy_from_slice(&plaintext);
    Ok(SectorKey::from_bytes(*key_bytes))
}
