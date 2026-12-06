use thiserror::Error;

/// Errors produced by proof verification. Every variant is a rejection.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProofError {
    #[error("no verifier registered for proof system {proof_system}")]
    VerifierNotFound { proof_system: String },

    #[error("proof is for system {found}, the program requires {required}")]
    WrongProofSystem { required: String, found: String },

    #[error("entry is not a well-formed ciphertext: {reason}")]
    CiphertextMalformed { reason: String },

    #[error("ciphertext hash in the proof does not match the entry")]
    CiphertextHashMismatch,

    #[error("proof verification failed: {reason}")]
    VerificationFailed { reason: String },

    #[error("invalid proof format: {reason}")]
    InvalidProofFormat { reason: String },
}
