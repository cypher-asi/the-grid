//! Error types for cryptographic operations.

use thiserror::Error;

/// Errors that can occur during cryptographic operations.
#[derive(Debug, Error)]
pub enum CryptoError {
    /// HKDF expand produced an invalid output length.
    #[error("HKDF-SHA-512 expand failed: output length invalid")]
    HkdfExpandFailed,

    /// The operating system could not supply randomness.
    #[error("OS randomness unavailable: {0}")]
    RandomnessUnavailable(
        /// Detail message.
        String,
    ),

    /// ML-DSA-87 signing failed (randomness or rejection sampling).
    #[error("ML-DSA-87 signing failed")]
    SigningFailed,

    /// ML-DSA-87 signature did not verify.
    #[error("ML-DSA-87 signature verification failed")]
    SignatureVerifyFailed,

    /// An encoding named an algorithm or version this crate does not know.
    #[error("unknown {kind} identifier {id:#04x}")]
    UnknownAlgorithm {
        /// What was being decoded (`signature`, `KEM`, ...).
        kind: &'static str,
        /// The identifier byte that was found.
        id: u8,
    },

    /// A key, signature or ciphertext buffer had the wrong length.
    #[error("invalid {what} length: expected {expected}, got {got}")]
    InvalidLength {
        /// What was being decoded.
        what: &'static str,
        /// Expected byte count.
        expected: usize,
        /// Actual byte count.
        got: usize,
    },

    /// A key or encoding was the right length but is not valid.
    #[error("invalid {0}")]
    InvalidEncoding(
        /// What failed to decode, and why.
        &'static str,
    ),

    /// A DID string could not be parsed or did not match the expected format.
    #[error("invalid DID: {0}")]
    InvalidDid(
        /// Detail message.
        String,
    ),

    /// A public key does not hash to the DID or fingerprint it claims.
    #[error("public key fingerprint does not match the claimed DID")]
    FingerprintMismatch,

    /// Shamir secret splitting failed.
    #[cfg(feature = "shamir")]
    #[error("Shamir split failed: {0}")]
    ShamirSplitFailed(
        /// Detail message.
        String,
    ),

    /// Shamir secret recovery failed.
    #[cfg(feature = "shamir")]
    #[error("Shamir recovery failed: {0}")]
    ShamirRecoveryFailed(
        /// Detail message.
        String,
    ),

    /// NeuralKey has insufficient entropy (weak randomness detected).
    #[error("insufficient entropy: {0}")]
    InsufficientEntropy(
        /// Detail message.
        String,
    ),
}
