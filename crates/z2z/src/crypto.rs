//! Symmetric primitives shared by the handshake and the record layer.

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use sha2::Sha512;
use zeroize::Zeroizing;

use crate::error::Error;

/// A 32-byte secret key, zeroized on drop.
pub(crate) type Secret = Zeroizing<[u8; 32]>;

/// Poly1305 tag length.
pub(crate) const TAG_LEN: usize = 16;

/// `0u32 || counter u64 BE`.
fn nonce(counter: u64) -> Nonce {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&counter.to_be_bytes());
    Nonce::from(n)
}

fn cipher(key: &[u8; 32]) -> ChaCha20Poly1305 {
    ChaCha20Poly1305::new(&Key::from(*key))
}

/// ChaCha20-Poly1305 encryption with a counter nonce and no associated data.
pub(crate) fn seal(key: &[u8; 32], counter: u64, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
    cipher(key)
        .encrypt(&nonce(counter), plaintext)
        .map_err(|_| Error::Encrypt("ChaCha20-Poly1305"))
}

/// ChaCha20-Poly1305 decryption with a counter nonce and no associated data.
pub(crate) fn open(
    key: &[u8; 32],
    counter: u64,
    ciphertext: &[u8],
    what: &'static str,
) -> Result<Vec<u8>, Error> {
    cipher(key)
        .decrypt(&nonce(counter), ciphertext)
        .map_err(|_| Error::Decrypt(what))
}

/// HKDF-SHA-512 extract-and-expand to one 32-byte key.
pub(crate) fn hkdf(salt: Option<&[u8]>, ikm: &[u8], info: &[u8]) -> Result<Secret, Error> {
    let mut out = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha512>::new(salt, ikm)
        .expand(info, out.as_mut())
        .map_err(|_| Error::Config("HKDF output length"))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_and_nonce_binding() {
        let k = [9u8; 32];
        let ct = seal(&k, 5, b"abc").unwrap();
        assert_eq!(ct.len(), 3 + TAG_LEN);
        assert_eq!(open(&k, 5, &ct, "t").unwrap(), b"abc");
        assert!(open(&k, 6, &ct, "t").is_err());
        assert!(open(&[8u8; 32], 5, &ct, "t").is_err());
    }

    #[test]
    fn nonce_layout() {
        let n = nonce(0x0102_0304_0506_0708);
        assert_eq!(n.as_slice(), &[0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]);
    }
}
