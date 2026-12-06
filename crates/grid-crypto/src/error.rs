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
    /// A key envelope entry's sender or recipient fingerprint does not match
    /// the keys it was opened with.
    #[error("key envelope sender or recipient does not match the given keys")]
    EnvelopeKeyMismatch,
    /// A key envelope entry's signature is malformed or does not verify
    /// under the sender's key.
    #[error("key envelope signature invalid")]
    EnvelopeSignatureInvalid,
    /// A key envelope entry has a malformed field.
    #[error("malformed key envelope: {0}")]
    MalformedEnvelope(&'static str),
    /// An append's writer key or signature does not decode.
    #[error("malformed writer signature: {0}")]
    MalformedWriter(&'static str),
    /// An append's writer signature does not verify under the writer key.
    #[error("writer signature invalid")]
    WriterSignatureInvalid,
    /// Error from the underlying `zid` crate.
    #[error("zid: {0}")]
    Neural(#[from] zid::CryptoError),
}
