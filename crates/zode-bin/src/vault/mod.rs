//! The encrypted profile vault (format v2).
//!
//! The vault holds the identity root key (zid `NeuralKey`), the active
//! machine key's coordinates and the libp2p keypair, CBOR-encoded and sealed
//! with XChaCha20-Poly1305 under an Argon2id key. See [`header`] for the
//! byte layout. The header is the AEAD associated data, so tampering with any
//! header field fails decryption; out-of-range KDF parameters are rejected
//! before Argon2 runs.
//!
//! Format v1 (all Shamir shares, default Argon2, no header) is not read: zid
//! 0.3 changed every derived key anyway, so an old vault is refused with an
//! error that tells the user to recover from their shares.

mod crypto;
mod file;
mod header;
pub(crate) mod root_key;

#[cfg(test)]
mod tests;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub(crate) use crypto::SessionVaultKey;
pub(crate) use file::{load_vault, save_vault};
pub(crate) use header::VaultFile;
use header::{KdfBounds, KdfParams};

/// Initial capacity of password buffers. Typing a password shorter than this
/// never reallocates the buffer, so no unzeroized copy is left in freed
/// memory by growth.
const PASSWORD_CAPACITY: usize = 256;

/// A password typed by the user. Zeroized when dropped; call `zeroize()`
/// (not `clear()`) to wipe it in place right after use.
///
/// Residual risk: egui keeps its own copies of typed text (undo history,
/// IME and layout buffers) that this type cannot wipe.
pub(crate) type PasswordBuffer = Zeroizing<String>;

/// An empty password buffer with room for a typical password.
pub(crate) fn new_password_buffer() -> PasswordBuffer {
    Zeroizing::new(String::with_capacity(PASSWORD_CAPACITY))
}

/// Everything the vault protects. Zeroized on drop.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(crate) struct VaultPlaintext {
    /// The identity root key (zid `NeuralKey` bytes).
    pub root_key: [u8; 32],
    pub identity_id: [u8; 16],
    pub machine_id: [u8; 16],
    pub epoch: u64,
    pub capabilities: u32,
    /// libp2p keypair, protobuf-encoded.
    pub libp2p_keypair: Vec<u8>,
}

impl std::fmt::Debug for VaultPlaintext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultPlaintext")
            .field("root_key", &"[REDACTED]")
            .field("identity_id", &hex::encode(self.identity_id))
            .field("machine_id", &hex::encode(self.machine_id))
            .field("epoch", &self.epoch)
            .field("capabilities", &self.capabilities)
            .field(
                "libp2p_keypair",
                &format_args!("[REDACTED; {} bytes]", self.libp2p_keypair.len()),
            )
            .finish()
    }
}

/// Seal `plaintext` in a new vault under `password` with the default
/// Argon2id parameters. Returns the vault and the session key that re-saves
/// it without the password.
pub(crate) fn encrypt_vault(
    plaintext: &VaultPlaintext,
    password: &str,
) -> Result<(VaultFile, SessionVaultKey), VaultError> {
    encrypt_vault_with_params(plaintext, password, KdfParams::DEFAULT)
}

fn encrypt_vault_with_params(
    plaintext: &VaultPlaintext,
    password: &str,
    kdf: KdfParams,
) -> Result<(VaultFile, SessionVaultKey), VaultError> {
    let key = SessionVaultKey::derive_new(password, kdf)?;
    let vault = key.seal(plaintext)?;
    Ok((vault, key))
}

/// Open `vault` with `password`. Returns the plaintext and the session key.
pub(crate) fn decrypt_vault(
    vault: &VaultFile,
    password: &str,
) -> Result<(VaultPlaintext, SessionVaultKey), VaultError> {
    SessionVaultKey::open(vault, password, &KdfBounds::PRODUCTION)
}

/// Errors from reading, writing, sealing or opening a vault.
#[derive(Debug)]
pub(crate) enum VaultError {
    /// Not a v2 vault: wrong magic, most likely a v1 vault.
    UnsupportedFormat,
    UnsupportedVersion(u8),
    UnsupportedKdf(u8),
    Truncated,
    KdfParamsOutOfRange(String),
    InvalidKeyLength,
    KeyDerivation(String),
    EncryptionFailed,
    DecryptionFailed,
    Serialize(String),
    DeserializeFailed(String),
    Io(String),
}

const RECOVER_HINT: &str =
    "recover your identity from your Neural Key shards and create a new profile";

impl std::fmt::Display for VaultError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedFormat => write!(
                f,
                "this vault was written by an older ZODE version (or is not a vault) \
                 and cannot be opened; {RECOVER_HINT}"
            ),
            Self::UnsupportedVersion(v) => write!(
                f,
                "vault format version {v} is not supported (expected {}); {RECOVER_HINT}",
                header::VAULT_VERSION
            ),
            Self::UnsupportedKdf(id) => write!(f, "unsupported vault KDF id {id}"),
            Self::Truncated => write!(f, "vault file is truncated"),
            Self::KdfParamsOutOfRange(e) => write!(f, "vault KDF parameters out of range: {e}"),
            Self::InvalidKeyLength => write!(f, "invalid key length"),
            Self::KeyDerivation(e) => write!(f, "key derivation failed: {e}"),
            Self::EncryptionFailed => write!(f, "encryption failed"),
            Self::DecryptionFailed => write!(f, "wrong password or corrupted vault"),
            Self::Serialize(e) => write!(f, "vault serialization failed: {e}"),
            Self::DeserializeFailed(e) => write!(f, "vault data corrupted: {e}"),
            Self::Io(e) => write!(f, "I/O error: {e}"),
        }
    }
}

impl std::error::Error for VaultError {}
