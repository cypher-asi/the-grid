//! Error type of the STARK shape proofs.

/// Everything that can fail when sealing, opening, proving or verifying,
/// with enough context to say why.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum StarkError {
    /// The content does not fit the bucket.
    #[error("content of {len} bytes exceeds the bucket capacity of {max} bytes")]
    ContentTooLarge { len: usize, max: usize },
    /// The decrypted plaintext elements are not a valid padded encoding.
    #[error("malformed padding: {0}")]
    MalformedPadding(&'static str),
    /// A serialized element is not a canonical field element.
    #[error("element {index} is not canonical")]
    NonCanonical { index: usize },
    /// A blob has the wrong length for its bucket.
    #[error("blob is {len} bytes, expected {expected}")]
    BlobLength { len: usize, expected: usize },
    /// A blob's length matches no bucket.
    #[error("blob of {len} bytes matches no bucket")]
    UnknownBlobLength { len: usize },
    /// A record does not fit or does not match its fixed layout.
    #[error("fixed layout: {0}")]
    Layout(String),
    /// Decryption found a tag mismatch.
    #[error("authentication tag mismatch")]
    TagMismatch,
    /// The OS random source failed.
    #[error("OS randomness unavailable: {0}")]
    Randomness(String),
    /// The configuration cannot hide the witness or cannot be built.
    #[error("invalid configuration: {0}")]
    Config(String),
    /// The prover failed.
    #[error("proving failed: {0}")]
    Proving(String),
    /// The proof was rejected.
    #[error("verification failed: {0}")]
    Verification(String),
    /// The upstream verifier panicked on the proof (treated as a rejection).
    #[error("verifier panicked on a malformed proof")]
    VerifierPanicked,
    /// Proof (de)serialization failed.
    #[error("proof encoding: {0}")]
    Encoding(String),
}
