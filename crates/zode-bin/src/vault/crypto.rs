//! Key derivation and AEAD sealing of the vault plaintext.
//!
//! The password only ever feeds Argon2id. The session keeps the derived key
//! ([`SessionVaultKey`]) so the vault can be re-saved without the password;
//! the key, the CBOR plaintext and the decrypted bytes zeroize on drop.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::RngCore;
use zeroize::Zeroizing;

use super::header::{KdfBounds, KdfParams, VaultFile, VaultHeader, NONCE_LEN, SALT_LEN};
use super::{VaultError, VaultPlaintext};

const KEY_LEN: usize = 32;

/// Room for the CBOR plaintext (about 300 bytes with a libp2p keypair), so
/// the zeroized buffer is not reallocated and no stale copy is left behind.
const PLAINTEXT_CAPACITY: usize = 1024;

/// The vault encryption key derived from the password, kept for the session
/// instead of the password itself.
///
/// The salt and KDF parameters are kept with it: any vault sealed with this
/// key carries them in its header, so it still opens with the password.
pub(crate) struct SessionVaultKey {
    key: Zeroizing<[u8; KEY_LEN]>,
    kdf: KdfParams,
    salt: [u8; SALT_LEN],
}

impl std::fmt::Debug for SessionVaultKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionVaultKey")
            .field("key", &"[REDACTED]")
            .field("kdf", &self.kdf)
            .finish_non_exhaustive()
    }
}

impl SessionVaultKey {
    /// Derive a key for a new vault from `password`, a fresh random salt and
    /// the given KDF parameters.
    pub(crate) fn derive_new(password: &str, kdf: KdfParams) -> Result<Self, VaultError> {
        let mut salt = [0u8; SALT_LEN];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        let key = derive_key(password.as_bytes(), &kdf, &salt)?;
        Ok(Self { key, kdf, salt })
    }

    /// Open `vault` with `password`. The KDF parameters are checked against
    /// `bounds` before Argon2 runs. Returns the plaintext and the key, so the
    /// session can re-save the vault later.
    pub(crate) fn open(
        vault: &VaultFile,
        password: &str,
        bounds: &KdfBounds,
    ) -> Result<(VaultPlaintext, Self), VaultError> {
        let header = &vault.header;
        bounds.check(&header.kdf)?;
        let key = derive_key(password.as_bytes(), &header.kdf, &header.salt)?;
        let plaintext = open_with_key(&key, header, &vault.ciphertext)?;
        let session = Self {
            key,
            kdf: header.kdf,
            salt: header.salt,
        };
        Ok((plaintext, session))
    }

    /// Encrypt `plaintext` under this key with a fresh random nonce.
    pub(crate) fn seal(&self, plaintext: &VaultPlaintext) -> Result<VaultFile, VaultError> {
        let mut nonce = [0u8; NONCE_LEN];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let header = VaultHeader {
            kdf: self.kdf,
            salt: self.salt,
            nonce,
        };
        let ciphertext = seal_with_key(&self.key, &header, plaintext)?;
        Ok(VaultFile { header, ciphertext })
    }

    /// KDF parameters this key was derived with.
    #[cfg(test)]
    pub(crate) fn kdf(&self) -> KdfParams {
        self.kdf
    }
}

fn derive_key(
    password: &[u8],
    kdf: &KdfParams,
    salt: &[u8; SALT_LEN],
) -> Result<Zeroizing<[u8; KEY_LEN]>, VaultError> {
    let params = Params::new(kdf.m_cost_kib, kdf.t_cost, kdf.p_cost, Some(KEY_LEN))
        .map_err(|e| VaultError::KeyDerivation(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(password, salt, key.as_mut())
        .map_err(|e| VaultError::KeyDerivation(e.to_string()))?;
    Ok(key)
}

fn cipher(key: &[u8; KEY_LEN]) -> Result<XChaCha20Poly1305, VaultError> {
    XChaCha20Poly1305::new_from_slice(key).map_err(|_| VaultError::InvalidKeyLength)
}

pub(super) fn seal_with_key(
    key: &[u8; KEY_LEN],
    header: &VaultHeader,
    plaintext: &VaultPlaintext,
) -> Result<Vec<u8>, VaultError> {
    let mut cbor = Zeroizing::new(Vec::with_capacity(PLAINTEXT_CAPACITY));
    ciborium::into_writer(plaintext, &mut *cbor)
        .map_err(|e| VaultError::Serialize(e.to_string()))?;
    let aad = header.encode();
    cipher(key)?
        .encrypt(
            XNonce::from_slice(&header.nonce),
            Payload {
                msg: &cbor,
                aad: &aad,
            },
        )
        .map_err(|_| VaultError::EncryptionFailed)
}

pub(super) fn open_with_key(
    key: &[u8; KEY_LEN],
    header: &VaultHeader,
    ciphertext: &[u8],
) -> Result<VaultPlaintext, VaultError> {
    let aad = header.encode();
    let cbor = Zeroizing::new(
        cipher(key)?
            .decrypt(
                XNonce::from_slice(&header.nonce),
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| VaultError::DecryptionFailed)?,
    );
    ciborium::de::from_reader(cbor.as_slice())
        .map_err(|e| VaultError::DeserializeFailed(e.to_string()))
}
