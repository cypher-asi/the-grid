use thiserror::Error;

/// Errors that can occur during Grid cryptographic operations.
#[derive(Debug, Error)]
pub enum CryptoError {
    /// Sealed ciphertext is too short to contain nonce + tag.
    #[error("ciphertext too short: {len} bytes, minimum {min}")]
    CiphertextTooShort { len: usize, min: usize },
    /// AEAD encryption failed.
    #[error("AEAD encryption failed")]
    EncryptionFailed,
    /// AEAD decryption failed (wrong key, corrupted data, or AAD mismatch).
    #[error("AEAD decryption failed")]
    DecryptionFailed,
    /// HKDF expand failed during key derivation.
    #[error("HKDF expand failed")]
    HkdfExpandFailed,
    /// Padding or unpadding failed.
    #[error("padding error: {0}")]
    PaddingError(String),
    /// A key envelope entry names a suite this crate does not support.
    #[error("unsupported key envelope suite {0}")]
    UnsupportedSuite(u8),
    /// A key envelope entry's recipient or sender fingerprint does not match
    /// the keys supplied to unwrap it.
    #[error("key envelope recipient or sender does not match the supplied keys")]
    EnvelopeKeyMismatch,
    /// A key envelope entry's signature is malformed or does not verify.
    #[error("key envelope signature invalid")]
    EnvelopeSignatureInvalid,
    /// A key envelope entry field has the wrong length or encoding.
    #[error("malformed key envelope: {0}")]
    MalformedEnvelope(&'static str),
    /// Error from the underlying `zid` crate.
    #[error("zid: {0}")]
    Neural(#[from] zid::CryptoError),
}
