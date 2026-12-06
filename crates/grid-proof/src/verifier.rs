use std::collections::HashMap;
use std::sync::Arc;

use grid_core::{Cid, FixedLayout, ProgramId, ProofSystem, SectorId, ShapeProof};

use crate::ProofError;

/// What a shape proof is checked against: everything public about one
/// append, taken from the request, never from the proof.
#[derive(Debug, Clone, Copy)]
pub struct ShapeStatement<'a> {
    pub program_id: &'a ProgramId,
    pub sector_id: &'a SectorId,
    /// The stored entry (the sealed ciphertext).
    pub entry: &'a [u8],
    /// The record layout the program requires the plaintext to conform to,
    /// from the program's rules; `None` proves no schema.
    pub layout: Option<&'a FixedLayout>,
}

/// Returned on successful verification, naming what was verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSector {
    pub cid: Cid,
    pub program_id: ProgramId,
}

impl VerifiedSector {
    /// The verified identity of `statement`.
    pub fn of(statement: &ShapeStatement<'_>) -> Self {
        Self {
            cid: Cid::from_ciphertext(statement.entry),
            program_id: *statement.program_id,
        }
    }
}

/// Shape proof verification for one proof system.
///
/// An implementation recomputes every public input from the
/// [`ShapeStatement`] and treats the fields of the [`ShapeProof`] as claims
/// that must agree with them. It never panics on malformed input.
pub trait ProofVerifier: Send + Sync {
    /// Verify `proof` for `statement`.
    fn verify(
        &self,
        statement: &ShapeStatement<'_>,
        proof: &ShapeProof,
    ) -> Result<VerifiedSector, ProofError>;
}

/// Registry of proof verifiers keyed by `ProofSystem`.
///
/// The zode looks up the verifier for the system the *program* requires; a
/// proof claiming a different system is rejected before any verifier runs.
pub struct ProofVerifierRegistry {
    verifiers: HashMap<ProofSystem, Arc<dyn ProofVerifier>>,
}

impl ProofVerifierRegistry {
    pub fn new() -> Self {
        Self {
            verifiers: HashMap::new(),
        }
    }

    /// Register a verifier for a proof system.
    pub fn register(&mut self, system: ProofSystem, verifier: Arc<dyn ProofVerifier>) {
        self.verifiers.insert(system, verifier);
    }

    /// Verify `proof` with the verifier for `required`, the system the
    /// program requires.
    pub fn verify(
        &self,
        required: ProofSystem,
        statement: &ShapeStatement<'_>,
        proof: &ShapeProof,
    ) -> Result<VerifiedSector, ProofError> {
        if proof.proof_system != required {
            return Err(ProofError::WrongProofSystem {
                required: format!("{required:?}"),
                found: format!("{:?}", proof.proof_system),
            });
        }
        let verifier =
            self.verifiers
                .get(&required)
                .ok_or_else(|| ProofError::VerifierNotFound {
                    proof_system: format!("{required:?}"),
                })?;
        verifier.verify(statement, proof)
    }

    /// Check whether a verifier is registered for the given system.
    pub fn has_verifier(&self, system: &ProofSystem) -> bool {
        self.verifiers.contains_key(system)
    }
}

impl Default for ProofVerifierRegistry {
    fn default() -> Self {
        Self::new()
    }
}
