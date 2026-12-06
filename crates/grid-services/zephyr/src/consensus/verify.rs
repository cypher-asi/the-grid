//! Signature checks and vote signing for the consensus engine.
//!
//! Every check fails closed: the signer must be a committee member, its
//! verifying key must fingerprint to the claimed validator id, and the
//! ML-DSA-87 signature must verify over the domain-separated block hash.

use std::collections::HashSet;

use grid_programs_zephyr::{Block, BlockVote, EpochId, FinalityCertificate, ValidatorInfo, ZoneId};

use crate::crypto::{sign_vote, verify_proposal_sig, verify_vote_sig, ConsensusSigner, SignError};

/// Whether `id` is a member of `committee`.
pub(crate) fn in_committee(committee: &[ValidatorInfo], id: &[u8; 32]) -> bool {
    committee.iter().any(|v| v.validator_id == *id)
}

/// Whether the proposer signature verifies (proposal domain) under the
/// carried key and that key belongs to `header.proposer_id`.
pub(crate) fn proposal_signature_valid(proposal: &Block) -> bool {
    verify_proposal_sig(
        &proposal.block_hash,
        &proposal.proposer_pk,
        &proposal.proposer_sig,
        &proposal.header.proposer_id,
    )
}

/// Whether the vote signature verifies (vote domain) under the carried key
/// and that key belongs to `voter_id`.
pub(crate) fn vote_signature_valid(vote: &BlockVote) -> bool {
    verify_vote_sig(
        &vote.block_hash,
        &vote.voter_pk,
        &vote.signature,
        &vote.voter_id,
    )
}

/// Count distinct committee members with a valid vote-domain signature on
/// `cert.block_hash`, stopping once `quorum` is reached. Non-members and
/// repeated validators are skipped before any signature is verified, so at
/// most one verification runs per committee member.
pub(crate) fn count_valid_cert_signatures(
    committee: &[ValidatorInfo],
    cert: &FinalityCertificate,
    quorum: usize,
) -> usize {
    let mut seen: HashSet<[u8; 32]> = HashSet::new();
    let mut valid = 0usize;
    for cs in &cert.signatures {
        if valid >= quorum {
            break;
        }
        if !in_committee(committee, &cs.validator_id) || !seen.insert(cs.validator_id) {
            continue;
        }
        if verify_vote_sig(
            &cert.block_hash,
            &cs.public_key,
            &cs.signature,
            &cs.validator_id,
        ) {
            valid += 1;
        }
    }
    valid
}

/// Build and sign a vote for `block_hash` (vote domain).
pub(crate) fn make_vote(
    zone_id: ZoneId,
    epoch: EpochId,
    block_hash: [u8; 32],
    voter_id: [u8; 32],
    signer: &(impl ConsensusSigner + ?Sized),
) -> Result<BlockVote, SignError> {
    let signed = sign_vote(signer, &block_hash)?;
    Ok(BlockVote {
        zone_id,
        epoch,
        block_hash,
        voter_id,
        voter_pk: signed.public_key,
        signature: signed.signature,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use grid_programs_zephyr::CertSignature;

    fn signers(n: u8) -> Vec<z2z::LocalSigner> {
        (0..n)
            .map(|i| z2z::LocalSigner::from_seed(&[i; 32]))
            .collect()
    }

    fn committee(signers: &[z2z::LocalSigner]) -> Vec<ValidatorInfo> {
        signers
            .iter()
            .map(|s| ValidatorInfo {
                validator_id: *s.node_id().as_bytes(),
                p2p_endpoint: String::new(),
            })
            .collect()
    }

    fn cert_sig(s: &z2z::LocalSigner, block: &[u8; 32]) -> CertSignature {
        let v = make_vote(0, 0, *block, *s.node_id().as_bytes(), s).unwrap();
        CertSignature {
            validator_id: v.voter_id,
            public_key: v.voter_pk,
            signature: v.signature,
        }
    }

    fn cert(block: [u8; 32], signatures: Vec<CertSignature>) -> FinalityCertificate {
        FinalityCertificate {
            zone_id: 0,
            epoch: 0,
            height: 0,
            parent_hash: [0; 32],
            block_hash: block,
            signatures,
        }
    }

    #[test]
    fn vote_verifies_and_rejects_key_swap() {
        let s = signers(2);
        let mut vote = make_vote(0, 0, [1; 32], *s[0].node_id().as_bytes(), &s[0]).unwrap();
        assert!(vote_signature_valid(&vote));
        // Claiming another validator's id with our own key fails.
        vote.voter_id = *s[1].node_id().as_bytes();
        assert!(!vote_signature_valid(&vote));
    }

    #[test]
    fn duplicate_cert_signatures_count_once() {
        let s = signers(3);
        let c = committee(&s);
        let block = [5; 32];
        let one = cert_sig(&s[0], &block);
        let dup = cert(block, vec![one.clone(), one.clone(), one]);
        assert_eq!(count_valid_cert_signatures(&c, &dup, 3), 1);
        let good = cert(
            block,
            vec![cert_sig(&s[0], &block), cert_sig(&s[1], &block)],
        );
        assert_eq!(count_valid_cert_signatures(&c, &good, 3), 2);
    }

    #[test]
    fn cert_rejects_outsiders_and_wrong_keys() {
        let s = signers(3);
        let c = committee(&s[..2]);
        let block = [6; 32];
        let outsider = cert_sig(&s[2], &block);
        let mut swapped = cert_sig(&s[0], &block);
        swapped.public_key = cert_sig(&s[1], &block).public_key;
        let bad = cert(block, vec![outsider, swapped]);
        assert_eq!(count_valid_cert_signatures(&c, &bad, 2), 0);
    }
}
