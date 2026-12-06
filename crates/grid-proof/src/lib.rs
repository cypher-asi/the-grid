#![forbid(unsafe_code)]
//! Pluggable shape proof verification for the Grid.
//!
//! Provides the [`ProofVerifier`] trait that zodes use to verify the shape
//! proofs attached to encrypted entries, and the [`ProofVerifierRegistry`]
//! that picks a verifier by the proof system a program requires.
//!
//! # Proof semantics
//!
//! A shape proof attests, in zero knowledge, that an encrypted entry is a
//! well-formed encryption bound to its program and sector. The statement is
//! rebuilt from the append itself ([`ShapeStatement`]); nothing public is
//! taken from the proof. The concrete system is `grid-proof-stark`.

mod error;
mod verifier;

pub use error::ProofError;
pub use verifier::{ProofVerifier, ProofVerifierRegistry, ShapeStatement, VerifiedSector};

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use grid_core::{CiphertextHash, ProgramId, ProofSystem, SchemaHash, SectorId, ShapeProof};

    use super::*;

    /// Accepts a proof whose bytes equal the entry.
    struct EchoVerifier;

    impl ProofVerifier for EchoVerifier {
        fn verify(
            &self,
            statement: &ShapeStatement<'_>,
            proof: &ShapeProof,
        ) -> Result<VerifiedSector, ProofError> {
            if proof.proof_bytes == statement.entry {
                Ok(VerifiedSector::of(statement))
            } else {
                Err(ProofError::VerificationFailed {
                    reason: "bytes differ".into(),
                })
            }
        }
    }

    fn proof(system: ProofSystem, bytes: &[u8]) -> ShapeProof {
        ShapeProof {
            proof_system: system,
            ciphertext_hash: CiphertextHash(vec![0; 48]),
            proof_bytes: bytes.to_vec(),
            schema_hash: SchemaHash(Vec::new()),
            size_bucket: 1024,
        }
    }

    fn registry() -> ProofVerifierRegistry {
        let mut registry = ProofVerifierRegistry::new();
        registry.register(ProofSystem::Stark, Arc::new(EchoVerifier));
        registry
    }

    fn ids() -> (ProgramId, SectorId) {
        (
            ProgramId::from_descriptor_bytes(b"test program"),
            SectorId::from_bytes(b"sector".to_vec()),
        )
    }

    #[test]
    fn dispatches_on_the_required_system() {
        let (program_id, sector_id) = ids();
        let statement = ShapeStatement {
            program_id: &program_id,
            sector_id: &sector_id,
            entry: b"entry",
            layout: None,
        };
        let verified = registry()
            .verify(
                ProofSystem::Stark,
                &statement,
                &proof(ProofSystem::Stark, b"entry"),
            )
            .expect("verifies");
        assert_eq!(verified, VerifiedSector::of(&statement));
        assert!(registry()
            .verify(
                ProofSystem::Stark,
                &statement,
                &proof(ProofSystem::Stark, b"other")
            )
            .is_err());
    }

    #[test]
    fn a_proof_claiming_another_system_is_rejected() {
        let (program_id, sector_id) = ids();
        let statement = ShapeStatement {
            program_id: &program_id,
            sector_id: &sector_id,
            entry: b"entry",
            layout: None,
        };
        let result = registry().verify(
            ProofSystem::Stark,
            &statement,
            &proof(ProofSystem::None, b"entry"),
        );
        assert!(matches!(result, Err(ProofError::WrongProofSystem { .. })));
    }

    #[test]
    fn a_missing_verifier_is_an_error() {
        let (program_id, sector_id) = ids();
        let statement = ShapeStatement {
            program_id: &program_id,
            sector_id: &sector_id,
            entry: b"entry",
            layout: None,
        };
        let registry = ProofVerifierRegistry::new();
        assert!(!registry.has_verifier(&ProofSystem::Stark));
        let result = registry.verify(
            ProofSystem::Stark,
            &statement,
            &proof(ProofSystem::Stark, b"entry"),
        );
        assert!(matches!(result, Err(ProofError::VerifierNotFound { .. })));
    }

    #[test]
    fn proof_verifier_is_object_safe() {
        let verifier: Box<dyn ProofVerifier> = Box::new(EchoVerifier);
        let (program_id, sector_id) = ids();
        let statement = ShapeStatement {
            program_id: &program_id,
            sector_id: &sector_id,
            entry: b"x",
            layout: None,
        };
        assert!(verifier
            .verify(&statement, &proof(ProofSystem::Stark, b"x"))
            .is_ok());
    }
}
