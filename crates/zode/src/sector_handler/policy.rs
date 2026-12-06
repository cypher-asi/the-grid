//! Content checks for one append: channel mode, writer signature, write
//! policy and the mode-specific payload check.
//!
//! Order (every path, after access, size and before quota):
//! 1. The program accepts the append's channel mode.
//! 2. Writer: a remote append (every network request, every RPC call and
//!    every gossip message) must carry an ML-DSA-87 writer signature over
//!    [`grid_core::append_signing_bytes`], and it must verify.
//!    Exception: appends from in-process services ([`RequestOrigin::Local`])
//!    may omit it. They are this node's own service state; the node gets
//!    its own ML-DSA machine key in Phase 4 (p4-node-identity), which will
//!    sign them. A local append that does carry a writer is verified.
//! 3. Write policy: `OwnerOnly` requires the sector id derived from the
//!    writer's DID, and a public ZID record owned by the writer.
//! 4. Encrypted entries get the program's shape proof check; public
//!    entries must carry no proof and match the program's field schema.

use grid_core::{
    ChannelMode, Cid, GossipSectorAppend, ProgramId, ProofSystem, SectorAppendRequest,
    SectorBatchAppendEntry, SectorId, ShapeProof, WriterSignature,
};
use grid_programs_zid::{sector_id_for_owner, ZidMessage};
use grid_storage::SectorStore;
use subtle::ConstantTimeEq;

use super::{RequestOrigin, SectorRequestHandler};
use crate::config::{ProgramRules, WritePolicy};
use crate::types::GossipRejectReason;

/// The parts of one append that the checks look at.
pub(super) struct AppendCandidate<'a> {
    pub(super) program_id: &'a ProgramId,
    pub(super) sector_id: &'a SectorId,
    pub(super) mode: ChannelMode,
    pub(super) entry: &'a [u8],
    pub(super) shape_proof: Option<&'a ShapeProof>,
    pub(super) writer: Option<&'a WriterSignature>,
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

    pub(super) fn from_batch_entry(
        program_id: &'a ProgramId,
        entry: &'a SectorBatchAppendEntry,
    ) -> Self {
        Self {
            program_id,
            sector_id: &entry.sector_id,
            mode: entry.mode,
            entry: &entry.entry,
            shape_proof: entry.shape_proof.as_ref(),
            writer: entry.writer.as_ref(),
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

impl<S: SectorStore> SectorRequestHandler<S> {
    fn rules_for(&self, program_id: &ProgramId) -> ProgramRules {
        self.program_rules
            .get(program_id)
            .cloned()
            .unwrap_or_default()
    }

    /// Run checks 1 to 4 of the module docs.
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
        self.check_writer(candidate, &rules, origin)?;
        match candidate.mode {
            ChannelMode::Encrypted => self.verify_proof_detailed(
                rules.proof_system,
                candidate.program_id,
                candidate.entry,
                candidate.shape_proof,
            ),
            ChannelMode::Public => check_public_entry(candidate, &rules),
        }
    }

    fn check_writer(
        &self,
        candidate: &AppendCandidate<'_>,
        rules: &ProgramRules,
        origin: RequestOrigin,
    ) -> Result<(), GossipRejectReason> {
        let Some(writer) = candidate.writer else {
            return match origin {
                RequestOrigin::Local => Ok(()),
                RequestOrigin::Remote => {
                    self.metrics.inc_policy_rejection();
                    Err(GossipRejectReason::WriterMissing)
                }
            };
        };
        let fingerprint = grid_crypto::verify_append(
            writer,
            candidate.program_id,
            candidate.sector_id,
            candidate.mode,
            candidate.entry,
        )
        .map_err(|_| {
            self.metrics.inc_policy_rejection();
            GossipRejectReason::WriterSignatureInvalid
        })?;
        match rules.write_policy {
            WritePolicy::Authenticated => Ok(()),
            WritePolicy::OwnerOnly => {
                check_owner(candidate, &fingerprint.to_did()).inspect_err(|_| {
                    self.metrics.inc_policy_rejection();
                })
            }
        }
    }

    /// Verify the shape proof of an encrypted entry when the program
    /// requires one.
    fn verify_proof_detailed(
        &self,
        proof_system: Option<ProofSystem>,
        program_id: &ProgramId,
        entry: &[u8],
        proof: Option<&ShapeProof>,
    ) -> Result<(), GossipRejectReason> {
        match proof_system {
            None | Some(ProofSystem::None) => return Ok(()),
            Some(_) => {}
        }
        let shape_proof = proof.ok_or(GossipRejectReason::ProofMissing)?;

        let actual_ct_hash = grid_crypto::poseidon_ciphertext_hash(entry)
            .map_err(|_| GossipRejectReason::CiphertextMalformed)?;
        let hash_matches: bool = actual_ct_hash
            .as_slice()
            .ct_eq(&shape_proof.ciphertext_hash)
            .into();
        if !hash_matches {
            return Err(GossipRejectReason::CiphertextHashMismatch);
        }

        let mut payload_ctx = Vec::with_capacity(68);
        payload_ctx.extend_from_slice(&shape_proof.ciphertext_hash);
        payload_ctx.extend_from_slice(&shape_proof.schema_hash);
        payload_ctx.extend_from_slice(&shape_proof.size_bucket.to_le_bytes());

        let cid = Cid::from_ciphertext(entry);
        self.proof_registry
            .verify(
                &shape_proof.proof_system,
                &cid,
                program_id,
                0,
                &shape_proof.proof_bytes,
                Some(&payload_ctx),
            )
            .map_err(|e| GossipRejectReason::ProofVerificationFailed {
                detail: e.to_string(),
            })?;
        Ok(())
    }
}

/// `OwnerOnly`: the sector belongs to the writer, and a public record in it
/// names the writer as owner and publishes the writer's key.
fn check_owner(
    candidate: &AppendCandidate<'_>,
    writer_did: &str,
) -> Result<(), GossipRejectReason> {
    if sector_id_for_owner(writer_did) != *candidate.sector_id {
        return Err(GossipRejectReason::WriterNotAllowed);
    }
    if candidate.mode == ChannelMode::Public {
        let record = ZidMessage::decode_canonical(candidate.entry).map_err(|e| {
            GossipRejectReason::SchemaViolation {
                detail: format!("not a ZID record: {e}"),
            }
        })?;
        let owner_matches: bool = record
            .owner_did
            .as_bytes()
            .ct_eq(writer_did.as_bytes())
            .into();
        if !owner_matches || record.verify_owner().is_err() {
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
