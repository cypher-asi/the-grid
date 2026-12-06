//! Session key material: the Argon2id-derived vault key (never the
//! password) and the in-memory root key.

use std::sync::Arc;

use chacha20poly1305::{
    aead::{Aead, KeyInit, OsRng, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand::RngCore;
use zeroize::Zeroizing;

use super::format::{derive_key, KdfParams, VaultHeader, HEADER_LEN, KEY_LEN, NONCE_LEN, SALT_LEN};
use super::{VaultError, VaultPlaintext};

/// Pre-allocated size for the CBOR plaintext buffer, large enough that
/// serialization does not reallocate (which would leave unzeroized copies).
const PLAINTEXT_CAPACITY: usize = 1024;

/// The derived vault key plus the header parameters it was derived with.
///
/// Kept for the session instead of the password: re-saving the vault seals
/// with this key, the same salt and parameters, and a fresh nonce.
pub(crate) struct SessionVaultKey {
    key: Zeroizing<[u8; KEY_LEN]>,
    params: KdfParams,
    salt: [u8; SALT_LEN],
}

impl std::fmt::Debug for SessionVaultKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionVaultKey")
            .field("key", &"[REDACTED]")
            .field("params", &self.params)
            .finish_non_exhaustive()
    }
}

impl SessionVaultKey {
    /// Derive a key for a new vault with a fresh random salt.
    pub(crate) fn derive_new(password: &str, params: KdfParams) -> Result<Self, VaultError> {
        let mut salt = [0u8; SALT_LEN];
        OsRng.fill_bytes(&mut salt);
        Self::derive(password, params, salt)
    }

    /// Derive the key for an existing header's parameters and salt.
    pub(crate) fn derive(
        password: &str,
        params: KdfParams,
        salt: [u8; SALT_LEN],
    ) -> Result<Self, VaultError> {
        let key = derive_key(password.as_bytes(), &params, &salt)?;
        Ok(Self { key, params, salt })
    }

    #[cfg(test)]
    pub(crate) fn params(&self) -> KdfParams {
        self.params
    }

    fn cipher(&self) -> Result<XChaCha20Poly1305, VaultError> {
        XChaCha20Poly1305::new_from_slice(self.key.as_slice())
            .map_err(|_| VaultError::InvalidKeyLength)
    }

    /// Encrypt `plaintext` into complete vault bytes with a fresh nonce.
    pub(crate) fn seal(&self, plaintext: &VaultPlaintext) -> Result<Vec<u8>, VaultError> {
        let mut nonce = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);
        let header = VaultHeader {
            params: self.params,
            salt: self.salt,
            nonce,
        }
        .encode();

        let mut cbor = Zeroizing::new(Vec::with_capacity(PLAINTEXT_CAPACITY));
        ciborium::into_writer(plaintext, &mut *cbor)
            .map_err(|e| VaultError::Io(format!("CBOR serialization: {e}")))?;

        let ciphertext = self
            .cipher()?
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: cbor.as_slice(),
                    aad: &header,
                },
            )
            .map_err(|_| VaultError::EncryptionFailed)?;

        let mut out = Vec::with_capacity(HEADER_LEN + ciphertext.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Decrypt `ciphertext`, authenticating `header_bytes` as associated data.
    pub(crate) fn open(
        &self,
        header_bytes: &[u8],
        nonce: &[u8; NONCE_LEN],
        ciphertext: &[u8],
    ) -> Result<VaultPlaintext, VaultError> {
        let cbor = Zeroizing::new(
            self.cipher()?
                .decrypt(
                    XNonce::from_slice(nonce),
                    Payload {
                        msg: ciphertext,
                        aad: header_bytes,
                    },
                )
                .map_err(|_| VaultError::DecryptionFailed)?,
        );
        ciborium::de::from_reader(cbor.as_slice())
            .map_err(|e| VaultError::DeserializeFailed(e.to_string()))
    }
}

/// Secret state held for an unlocked (or freshly created) identity.
///
/// Note: egui keeps its own copies of text typed into password fields
/// (undo history, layout galleys, reallocated buffers); those cannot be
/// zeroized from here and remain a residual risk until the process exits.
#[derive(Default)]
pub(crate) struct VaultSession {
    /// Root key of the loaded identity. `NeuralKey` zeroizes on drop; the
    /// `Arc` lets derivation threads borrow it without copying the bytes.
    pub root_key: Option<Arc<zid::NeuralKey>>,
    /// Key for re-sealing the active profile's vault.
    pub vault_key: Option<SessionVaultKey>,
}

impl VaultSession {
    /// Drop all session secrets.
    pub(crate) fn clear(&mut self) {
        self.root_key = None;
        self.vault_key = None;
    }
}
