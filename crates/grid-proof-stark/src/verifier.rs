//! Zode-side verification of shape proofs.
//!
//! Everything public is rebuilt from the append: the bucket from the blob
//! length, the ids from the request and the ciphertext hash from the blob.
//! The AIR is built from the bucket alone, never from the proof, and the
//! proof's size is bounded before it is decoded.

use grid_core::{MAX_SHAPE_PROOF_BYTES, ProofSystem, ShapeProof};
use grid_proof::{ProofError, ProofVerifier, ShapeStatement, VerifiedSector};
use subtle::ConstantTimeEq;

use crate::StarkError;
use crate::air::ShapeAir;
use crate::cipher::{ciphertext_hash, elements_to_bytes};
use crate::config::{FriSettings, decode_proof, log_height, stark_config, verify_shape};
use crate::params::Bucket;
use crate::shape::{parse_blob, sector_ids};

/// Verifier of STARK shape proofs, with the AIR of each bucket built once.
pub struct StarkShapeVerifier {
    one_k: ShapeAir,
    four_k: ShapeAir,
}

impl StarkShapeVerifier {
    /// Build the verifier for the production parameters.
    pub fn new() -> Result<Self, StarkError> {
        let fri = FriSettings::PRODUCTION;
        let air = |bucket| ShapeAir::new(bucket, log_height(bucket, &fri));
        Ok(Self {
            one_k: air(Bucket::OneK)?,
            four_k: air(Bucket::FourK)?,
        })
    }

    fn air(&self, bucket: Bucket) -> &ShapeAir {
        match bucket {
            Bucket::OneK => &self.one_k,
            Bucket::FourK => &self.four_k,
        }
    }

    /// Check `proof` against `statement`.
    pub fn check(
        &self,
        statement: &ShapeStatement<'_>,
        proof: &ShapeProof,
    ) -> Result<(), ProofError> {
        check_claims(proof)?;
        let (bucket, sealed) = parse_blob(statement.entry).map_err(malformed)?;
        if proof.size_bucket != bucket.nominal() {
            return Err(format_error(format!(
                "size bucket {} for a {}-byte blob",
                proof.size_bucket,
                statement.entry.len()
            )));
        }
        let ids = sector_ids(statement.program_id, statement.sector_id);
        let digest = ciphertext_hash(&sealed, &ids);
        let digest_bytes = elements_to_bytes(&digest);
        if !bool::from(digest_bytes.ct_eq(&proof.ciphertext_hash)) {
            return Err(ProofError::CiphertextHashMismatch);
        }
        let stark_proof =
            decode_proof(&proof.proof_bytes).map_err(|e| format_error(e.to_string()))?;
        let config = stark_config(&FriSettings::PRODUCTION, bucket).map_err(failed)?;
        verify_shape(
            &config,
            self.air(bucket),
            &stark_proof,
            &ids.public_values(&digest),
        )
        .map_err(failed)
    }
}

impl ProofVerifier for StarkShapeVerifier {
    fn verify(
        &self,
        statement: &ShapeStatement<'_>,
        proof: &ShapeProof,
    ) -> Result<VerifiedSector, ProofError> {
        self.check(statement, proof)?;
        Ok(VerifiedSector::of(statement))
    }
}

/// The claims a proof makes about itself that need no blob.
fn check_claims(proof: &ShapeProof) -> Result<(), ProofError> {
    if proof.proof_system != ProofSystem::Stark {
        return Err(ProofError::WrongProofSystem {
            required: format!("{:?}", ProofSystem::Stark),
            found: format!("{:?}", proof.proof_system),
        });
    }
    if proof.proof_bytes.len() > MAX_SHAPE_PROOF_BYTES {
        return Err(format_error(format!(
            "proof of {} bytes exceeds {MAX_SHAPE_PROOF_BYTES}",
            proof.proof_bytes.len()
        )));
    }
    if !proof.schema_hash.is_empty() {
        return Err(format_error(
            "schema hash given, but the statement proves no schema".into(),
        ));
    }
    Ok(())
}

fn malformed(e: StarkError) -> ProofError {
    ProofError::CiphertextMalformed {
        reason: e.to_string(),
    }
}

fn failed(e: StarkError) -> ProofError {
    ProofError::VerificationFailed {
        reason: e.to_string(),
    }
}

fn format_error(reason: String) -> ProofError {
    ProofError::InvalidProofFormat { reason }
}
