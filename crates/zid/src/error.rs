//! Error types for cryptographic operations.

use thiserror::Error;

/// Errors that can occur during cryptographic operations.
#[derive(Debug, Error)]
pub enum CryptoError {
    /// HKDF expand produced an invalid output length.
    #[error("HKDF expand failed: output length invalid")]
    HkdfExpandFailed,

    /// The operating system random number generator failed.
    #[error("randomness unavailable: {0}")]
    RandomnessUnavailable(
        /// Detail message.
        String,
    ),

    /// Producing a signature failed.
    #[error("signing failed")]
    SigningFailed,

    /// A signature did not verify.
    #[error("signature verification failed")]
    SignatureVerifyFailed,

    /// An algorithm identifier is not known to this crate.
    #[error("unknown {kind} algorithm id {id}")]
    UnknownAlgorithm {
        /// What kind of algorithm or format the id names.
        kind: &'static str,
        /// The id that was found.
        id: u8,
    },

    /// A buffer had an unexpected length.
    #[error("invalid {what} length: expected {expected}, got {got}")]
    InvalidLength {
        /// What the buffer holds.
        what: &'static str,
        /// Expected byte count.
        expected: usize,
        /// Actual byte count.
        got: usize,
    },

    /// A buffer has the right length but is not a valid encoding.
    #[error("invalid encoding: {0}")]
    InvalidEncoding(
        /// What failed to decode.
        &'static str,
    ),

    /// A DID string could not be parsed or is not canonical.
    #[error("invalid DID: {0}")]
    InvalidDid(
        /// Detail message.
        String,
    ),

    /// A key's fingerprint does not match the expected DID or fingerprint.
    #[error("fingerprint mismatch")]
    FingerprintMismatch,

    /// Shamir secret splitting failed.
    #[error("Shamir split failed: {0}")]
    ShamirSplitFailed(
        /// Detail message.
        String,
    ),

    /// Shamir secret recovery failed.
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
