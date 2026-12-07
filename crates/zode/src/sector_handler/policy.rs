//! Content checks on every append: channel mode, writer signature, write
//! policy, then the shape proof (encrypted entries) or the field schema
//! (public entries).
//!
//! The order matters: cheap structural checks run before the ML-DSA-87
//! verification, and the write policy needs the verified writer.
//!
//! Remote appends (network, RPC) and all gossip must carry a writer
//! signature. A [`RequestOrigin::Local`] append may omit it: services
//! append through `LocalSectorDispatch`, which signs with the node key, so
//! this exception is kept for tests that drive the handler directly and
//! for owner-only programs, where the owner must sign. A writer a local
//! append does attach is still verified.

use grid_core::ChannelMode;
use grid_core::{
    ErrorCode, GossipSectorAppend, ProgramId, ProofSystem, SectorAppendRequest,
    SectorBatchAppendEntry, SectorId, ShapeProof, WriterSignature,
};
use grid_crypto::VerifiedWriter;
use grid_programs_zid::{sector_id_for_owner, ZidMessage};
use grid_proof::{ProofError, ShapeStatement};
use grid_storage::SectorStore;
use zid::Fingerprint;

use super::{RequestOrigin, SectorRequestHandler};
use crate::config::{ProgramRules, WritePolicy};
use crate::types::GossipRejectReason;

/// One append, from any path, as the checks see it.
pub(super) struct AppendCandidate<'a> {
    pub program_id: &'a ProgramId,
    pub sector_id: &'a SectorId,
    pub mode: ChannelMode,
    pub entry: &'a [u8],
    pub shape_proof: Option<&'a ShapeProof>,
    pub writer: Option<&'a WriterSignature>,
}

impl<'a> AppendCandidate<'a> {
    pub(super) fn from_request(req: &'a SectorAppendRequest) -> Self {
        Self {
            program_id: &req.program_id,
            sector_id: &req.sector_id,
            mode: req.mode,
            entry: &req.entry,
            shape_proof: req.shape_proof.as_ref(),
            writer: req.writer.as_ref(),
        }
    }

    pub(super) fn from_batch(program_id: &'a ProgramId, e: &'a SectorBatchAppendEntry) -> Self {
        Self {
            program_id,
            sector_id: &e.sector_id,
            mode: e.mode,
            entry: &e.entry,
            shape_proof: e.shape_proof.as_ref(),
            writer: e.writer.as_ref(),
        }
    }

    pub(super) fn from_gossip(msg: &'a GossipSectorAppend) -> Self {
        Self {
            program_id: &msg.program_id,
            sector_id: &msg.sector_id,
            mode: msg.mode,
            entry: &msg.payload,
            shape_proof: msg.shape_proof.as_ref(),
            writer: msg.writer.as_ref(),
        }
    }
}

/// Wire error code for a detailed rejection reason.
pub(super) fn reason_to_code(reason: &GossipRejectReason) -> ErrorCode {
    use GossipRejectReason as R;
    match reason {
        R::ProgramNotSubscribed | R::SectorFiltered | R::ModeNotAllowed => ErrorCode::PolicyReject,
        R::WriterMissing | R::WriterSignatureInvalid | R::WriterNotAllowed => {
            ErrorCode::WriterUnauthorized
        }
        R::EntryTooLarge { .. }
        | R::ProofNotAllowed
        | R::SchemaViolation { .. }
        | R::StorageError { .. } => ErrorCode::InvalidPayload,
        R::ProofMissing
        | R::CiphertextMalformed
        | R::CiphertextHashMismatch
        | R::ProofVerificationFailed { .. } => ErrorCode::ProofInvalid,
        R::QuotaExceeded { .. } => ErrorCode::StorageFull,
    }
}

impl<S: SectorStore> SectorRequestHandler<S> {
    /// Run the mode, writer, policy and proof/schema checks.
    pub(super) fn check_content(
        &self,
        candidate: &AppendCandidate<'_>,
        origin: RequestOrigin,
    ) -> Result<(), GossipRejectReason> {
        let rules = self.rules_for(candidate.program_id);
        if !rules.allowed_modes.allows(candidate.mode) {
            self.metrics.inc_policy_rejection();
            return Err(GossipRejectReason::ModeNotAllowed);
        }
        let writer = self.check_writer(candidate, origin)?;
        check_write_policy(candidate, &rules, writer)?;
        match candidate.mode {
            ChannelMode::Encrypted => self.check_encrypted_entry(candidate, &rules),
            ChannelMode::Public => check_public_entry(candidate, &rules),
        }
    }

    fn rules_for(&self, program_id: &ProgramId) -> ProgramRules {
        self.program_rules
            .get(program_id)
            .cloned()
            .unwrap_or_default()
    }

    /// Verify the writer signature; `None` only for a local append without
    /// a writer.
    fn check_writer(
        &self,
        candidate: &AppendCandidate<'_>,
        origin: RequestOrigin,
    ) -> Result<Option<VerifiedWriter>, GossipRejectReason> {
        let Some(writer) = candidate.writer else {
            return match origin {
                RequestOrigin::Local => Ok(None),
                RequestOrigin::Remote => {
                    self.metrics.inc_policy_rejection();
                    Err(GossipRejectReason::WriterMissing)
                }
            };
        };
        grid_crypto::verify_append_writer(
            writer,
            candidate.program_id,
            candidate.sector_id,
            candidate.mode,
            candidate.entry,
        )
        .map(Some)
        .map_err(|_| {
            self.metrics.inc_policy_rejection();
            GossipRejectReason::WriterSignatureInvalid
        })
    }

    /// Encrypted entries carry the shape proof the program requires, and no
    /// proof when it requires none: a proof the zode does not check is
    /// never stored.
    fn check_encrypted_entry(
        &self,
        candidate: &AppendCandidate<'_>,
        rules: &ProgramRules,
    ) -> Result<(), GossipRejectReason> {
        match rules.proof_system {
            None | Some(ProofSystem::None) => match candidate.shape_proof {
                Some(_) => Err(GossipRejectReason::ProofNotAllowed),
                None => Ok(()),
            },
            Some(required) => self.verify_shape_proof(candidate, required, rules),
        }
    }

    /// Verify the proof with the verifier of the system the *program*
    /// requires; the statement comes from the append, not the proof.
    fn verify_shape_proof(
        &self,
        candidate: &AppendCandidate<'_>,
        required: ProofSystem,
        rules: &ProgramRules,
    ) -> Result<(), GossipRejectReason> {
        let proof = candidate
            .shape_proof
            .ok_or(GossipRejectReason::ProofMissing)?;
        let statement = ShapeStatement {
            program_id: candidate.program_id,
            sector_id: candidate.sector_id,
            entry: candidate.entry,
            layout: rules.layout.as_ref(),
        };
        self.proof_registry
            .verify(required, &statement, proof)
            .map(|_| ())
            .map_err(proof_reject_reason)
    }
}

fn proof_reject_reason(error: ProofError) -> GossipRejectReason {
    match error {
        ProofError::CiphertextMalformed { .. } => GossipRejectReason::CiphertextMalformed,
        ProofError::CiphertextHashMismatch => GossipRejectReason::CiphertextHashMismatch,
        other => GossipRejectReason::ProofVerificationFailed {
            detail: other.to_string(),
        },
    }
}

fn check_write_policy(
    candidate: &AppendCandidate<'_>,
    rules: &ProgramRules,
    writer: Option<VerifiedWriter>,
) -> Result<(), GossipRejectReason> {
    match rules.write_policy {
        WritePolicy::Authenticated => Ok(()),
        // A local append without a writer is the node's own service.
        WritePolicy::OwnerOnly => match writer {
            None => Ok(()),
            Some(writer) => check_owner(candidate, writer),
        },
    }
}

/// Owner-only programs: the writer may only write its own sector, and a
/// public record there must name the writer as owner with a matching key.
fn check_owner(
    candidate: &AppendCandidate<'_>,
    writer: VerifiedWriter,
) -> Result<(), GossipRejectReason> {
    if sector_id_for_owner(&writer.fingerprint().to_did()) != *candidate.sector_id
        && sector_id_for_owner(&writer.historical_fingerprint().to_did()) != *candidate.sector_id
    {
        return Err(GossipRejectReason::WriterNotAllowed);
    }
    if candidate.mode == ChannelMode::Public {
        let record = ZidMessage::decode_canonical(candidate.entry).map_err(|e| {
            GossipRejectReason::SchemaViolation {
                detail: e.to_string(),
            }
        })?;
        let owner_ok = Fingerprint::from_did(&record.owner_did)
            .map(|owner| {
                writer.matches(owner)
                    && sector_id_for_owner(&record.owner_did) == *candidate.sector_id
            })
            .unwrap_or(false);
        if !owner_ok || record.verify_owner().is_err() {
            return Err(GossipRejectReason::WriterNotAllowed);
        }
    }
    Ok(())
}

/// Public entries carry no shape proof and must match one of the program's
/// schemas.
fn check_public_entry(
    candidate: &AppendCandidate<'_>,
    rules: &ProgramRules,
) -> Result<(), GossipRejectReason> {
    if candidate.shape_proof.is_some() {
        return Err(GossipRejectReason::ProofNotAllowed);
    }
    let mut last_error = None;
    for schema in &rules.schemas {
        match schema.validate_cbor(candidate.entry) {
            Ok(()) => return Ok(()),
            Err(e) => last_error = Some(e),
        }
    }
    match last_error {
        Some(e) => Err(GossipRejectReason::SchemaViolation {
            detail: e.to_string(),
        }),
        None => Ok(()),
    }
}
