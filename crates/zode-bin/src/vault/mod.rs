//! Encrypted profile vault (format v3).
//!
//! The vault stores the 256-bit root key ([`zid::NeuralKey`]) directly,
//! encrypted with XChaCha20-Poly1305 under an Argon2id-derived key. A
//! versioned header ([`format`]) carries the KDF parameters, salt and nonce
//! and is bound to the ciphertext as AEAD associated data. Shamir shares are
//! never stored: they are produced on demand for export ([`shares`]) and
//! consumed for recovery only.
//!
//! Older vault files are rejected with an error telling the user to recover
//! from their shares: v1 (CBOR map of salt/nonce/ciphertext, holding all
//! shares) and v2 (same header, but holding a pre-quantum libp2p network
//! keypair instead of the ML-DSA-87 node key seed).

mod file;
mod format;
pub(crate) mod keys;
mod session;
mod shares;
mod unlock;

#[cfg(test)]
mod tests;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub(crate) use file::{load_vault, save_vault};
pub(crate) use format::KdfParams;
pub(crate) use session::{SessionVaultKey, VaultSession};
pub(crate) use shares::{export_shares, recover_root_key, SHARE_COUNT, SHARE_THRESHOLD};

/// Secret contents of a vault. Zeroized on drop; `Debug` redacts secrets.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(crate) struct VaultPlaintext {
    /// The 256-bit root key (NeuralKey) of the identity.
    pub root_key: [u8; 32],
    pub identity_id: [u8; 16],
    pub machine_id: [u8; 16],
    pub epoch: u64,
    pub capabilities: u32,
    /// 32-byte seed of the node's ML-DSA-87 network key
    /// ([`grid_net::NodeKey::from_seed`]). All zeros means "not set yet";
    /// unlock then generates one and seals it back.
    pub node_key_seed: [u8; 32],
}

impl VaultPlaintext {
    /// The node key seed, or `None` if it was never set (all zeros).
    pub(crate) fn node_key_seed(&self) -> Option<&[u8; 32]> {
        (self.node_key_seed != [0u8; 32]).then_some(&self.node_key_seed)
    }
}

impl std::fmt::Debug for VaultPlaintext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultPlaintext")
            .field("root_key", &"[REDACTED]")
            .field("identity_id", &hex::encode(self.identity_id))
            .field("machine_id", &hex::encode(self.machine_id))
            .field("epoch", &self.epoch)
            .field("capabilities", &self.capabilities)
            .field("node_key_seed", &"[REDACTED]")
            .finish()
    }
}

/// Encrypt `plaintext` under `password` with the default Argon2id
/// parameters ([`KdfParams::DEFAULT`]) and a fresh salt and nonce.
///
/// Returns the vault bytes and the session key, so the caller can re-seal
/// later without keeping the password.
pub(crate) fn encrypt_vault(
    plaintext: &VaultPlaintext,
    password: &str,
) -> Result<(Vec<u8>, SessionVaultKey), VaultError> {
    encrypt_vault_with_params(plaintext, password, KdfParams::DEFAULT)
}

/// [`encrypt_vault`] with explicit KDF parameters (tests use cheap ones).
pub(crate) fn encrypt_vault_with_params(
    plaintext: &VaultPlaintext,
    password: &str,
    params: KdfParams,
) -> Result<(Vec<u8>, SessionVaultKey), VaultError> {
    let key = SessionVaultKey::derive_new(password, params)?;
    let bytes = key.seal(plaintext)?;
    Ok((bytes, key))
}

/// Open a vault with `password`. KDF parameters outside the production
/// limits are rejected before Argon2 runs.
pub(crate) fn decrypt_vault(
    bytes: &[u8],
    password: &str,
) -> Result<(VaultPlaintext, SessionVaultKey), VaultError> {
    decrypt_vault_with_limits(bytes, password, &format::KdfLimits::PRODUCTION)
}

fn decrypt_vault_with_limits(
    bytes: &[u8],
    password: &str,
    limits: &format::KdfLimits,
) -> Result<(VaultPlaintext, SessionVaultKey), VaultError> {
    let (header, header_bytes, ciphertext) = format::VaultHeader::parse(bytes, limits)?;
    let key = SessionVaultKey::derive(password, header.params, header.salt)?;
    let plaintext = key.open(header_bytes, &header.nonce, ciphertext)?;
    Ok((plaintext, key))
}

const RECOVER_HINT: &str = "recover your identity from your Shamir shares";

#[derive(Debug)]
pub(crate) enum VaultError {
    /// Not a ZVLT vault (e.g. a v1 file from an older release).
    UnsupportedFormat,
    UnsupportedVersion(u8),
    UnsupportedKdf(u8),
    InvalidParams(String),
    Truncated,
    TooLarge,
    InvalidKeyLength,
    KeyDerivation(String),
    EncryptionFailed,
    DecryptionFailed,
    DeserializeFailed(String),
    Io(String),
}

impl std::fmt::Display for VaultError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VaultError::UnsupportedFormat => write!(
                f,
                "unsupported vault format (created by an older version?); \
                 delete this profile and {RECOVER_HINT}"
            ),
            VaultError::UnsupportedVersion(v) if *v < format::FORMAT_VERSION => write!(
                f,
                "unsupported vault version {v} (created by an older version, before the \
                 post-quantum network key); delete this profile and {RECOVER_HINT}"
            ),
            VaultError::UnsupportedVersion(v) => write!(
                f,
                "unsupported vault version {v} (expected {}); delete this profile and \
                 {RECOVER_HINT}",
                format::FORMAT_VERSION
            ),
            VaultError::UnsupportedKdf(id) => write!(f, "unsupported vault KDF id {id}"),
            VaultError::InvalidParams(e) => write!(f, "vault KDF parameters rejected: {e}"),
            VaultError::Truncated => write!(f, "vault file is truncated"),
            VaultError::TooLarge => {
                write!(f, "vault file exceeds {} bytes", file::MAX_VAULT_FILE_LEN)
            }
            VaultError::InvalidKeyLength => write!(f, "invalid key length"),
            VaultError::KeyDerivation(e) => write!(f, "key derivation failed: {e}"),
            VaultError::EncryptionFailed => write!(f, "encryption failed"),
            VaultError::DecryptionFailed => write!(f, "wrong password or corrupted vault"),
            VaultError::DeserializeFailed(e) => write!(f, "vault data corrupted: {e}"),
            VaultError::Io(e) => write!(f, "I/O error: {e}"),
        }
    }
}

impl std::error::Error for VaultError {}
