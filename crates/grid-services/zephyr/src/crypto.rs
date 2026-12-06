//! ML-DSA-87 signing and verification for Zephyr consensus.
//!
//! Every signed message is `domain || block_hash`, with the domain tags
//! [`PROPOSAL_DOMAIN`] and [`VOTE_DOMAIN`]. Certificates aggregate vote
//! signatures, so they verify under the vote domain. A validator id is the
//! node id (fingerprint) of the validator's ML-DSA-87 verifying key.

use grid_programs_zephyr::{PROPOSAL_DOMAIN, VOTE_DOMAIN};
use grid_service::NodeIdentity;

/// A signing failure.
#[derive(Debug, thiserror::Error)]
#[error("consensus signing failed: {0}")]
pub struct SignError(pub String);

/// Something that signs consensus messages with an ML-DSA-87 key.
pub trait ConsensusSigner {
    /// The encoded ML-DSA-87 verifying key (2592 bytes).
    fn verifying_key(&self) -> Vec<u8>;
    /// A raw ML-DSA-87 signature over `msg`.
    fn sign_raw(&self, msg: &[u8]) -> Result<Vec<u8>, SignError>;
}

impl ConsensusSigner for NodeIdentity {
    fn verifying_key(&self) -> Vec<u8> {
        self.public_key().to_vec()
    }

    fn sign_raw(&self, msg: &[u8]) -> Result<Vec<u8>, SignError> {
        self.sign(msg).map_err(|e| SignError(e.to_string()))
    }
}

impl ConsensusSigner for z2z::LocalSigner {
    fn verifying_key(&self) -> Vec<u8> {
        z2z::Signer::verifying_key(self)
    }

    fn sign_raw(&self, msg: &[u8]) -> Result<Vec<u8>, SignError> {
        z2z::Signer::sign(self, msg).map_err(|e| SignError(e.to_string()))
    }
}

/// A verifying key and the signature it made.
#[derive(Debug, Clone)]
pub struct Signed {
    pub public_key: Vec<u8>,
    pub signature: Vec<u8>,
}

/// The bytes signed for `block_hash` under `domain`.
fn signing_bytes(domain: &[u8], block_hash: &[u8; 32]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(domain.len() + block_hash.len());
    msg.extend_from_slice(domain);
    msg.extend_from_slice(block_hash);
    msg
}

fn sign_domain(
    signer: &(impl ConsensusSigner + ?Sized),
    domain: &[u8],
    block_hash: &[u8; 32],
) -> Result<Signed, SignError> {
    let signature = signer.sign_raw(&signing_bytes(domain, block_hash))?;
    Ok(Signed {
        public_key: signer.verifying_key(),
        signature,
    })
}

/// Sign a proposal's block hash under [`PROPOSAL_DOMAIN`].
pub fn sign_proposal(
    signer: &(impl ConsensusSigner + ?Sized),
    block_hash: &[u8; 32],
) -> Result<Signed, SignError> {
    sign_domain(signer, PROPOSAL_DOMAIN, block_hash)
}

/// Sign a vote on `block_hash` under [`VOTE_DOMAIN`].
pub fn sign_vote(
    signer: &(impl ConsensusSigner + ?Sized),
    block_hash: &[u8; 32],
) -> Result<Signed, SignError> {
    sign_domain(signer, VOTE_DOMAIN, block_hash)
}

/// Verify `signature` by `public_key` over `domain || block_hash`, and that
/// the key's node id is `expected_id`. Fails closed on any error.
pub fn verify_signed(
    domain: &[u8],
    block_hash: &[u8; 32],
    public_key: &[u8],
    signature: &[u8],
    expected_id: &[u8; 32],
) -> bool {
    match z2z::verify(public_key, &signing_bytes(domain, block_hash), signature) {
        // NodeId equality is constant time.
        Ok(node_id) => node_id == z2z::NodeId::from_bytes(*expected_id),
        Err(_) => false,
    }
}

/// Verify a proposer signature (proposal domain).
pub fn verify_proposal_sig(
    block_hash: &[u8; 32],
    public_key: &[u8],
    signature: &[u8],
    proposer_id: &[u8; 32],
) -> bool {
    verify_signed(
        PROPOSAL_DOMAIN,
        block_hash,
        public_key,
        signature,
        proposer_id,
    )
}

/// Verify a vote or certificate signature (vote domain).
pub fn verify_vote_sig(
    block_hash: &[u8; 32],
    public_key: &[u8],
    signature: &[u8],
    voter_id: &[u8; 32],
) -> bool {
    verify_signed(VOTE_DOMAIN, block_hash, public_key, signature, voter_id)
}

/// The validator id (node id) of an ML-DSA-87 verifying key.
pub fn validator_id_of(public_key: &[u8]) -> [u8; 32] {
    *z2z::NodeId::from_verifying_key(public_key).as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signer(seed: u8) -> z2z::LocalSigner {
        z2z::LocalSigner::from_seed(&[seed; 32])
    }

    #[test]
    fn vote_round_trip_and_id_binding() {
        let s = signer(1);
        let id = validator_id_of(&ConsensusSigner::verifying_key(&s));
        assert_eq!(&id, s.node_id().as_bytes());
        let hash = [7u8; 32];
        let signed = sign_vote(&s, &hash).unwrap();
        assert_eq!(signed.public_key.len(), z2z::identity::VERIFYING_KEY_LEN);
        assert_eq!(signed.signature.len(), z2z::identity::SIGNATURE_LEN);
        assert!(verify_vote_sig(
            &hash,
            &signed.public_key,
            &signed.signature,
            &id
        ));
        // Wrong expected id.
        let other = validator_id_of(&ConsensusSigner::verifying_key(&signer(2)));
        assert!(!verify_vote_sig(
            &hash,
            &signed.public_key,
            &signed.signature,
            &other
        ));
        // Wrong block hash.
        assert!(!verify_vote_sig(
            &[8u8; 32],
            &signed.public_key,
            &signed.signature,
            &id
        ));
    }

    #[test]
    fn domains_do_not_cross() {
        let s = signer(3);
        let hash = [9u8; 32];
        let id = validator_id_of(&ConsensusSigner::verifying_key(&s));
        let vote = sign_vote(&s, &hash).unwrap();
        let prop = sign_proposal(&s, &hash).unwrap();
        assert!(!verify_proposal_sig(
            &hash,
            &vote.public_key,
            &vote.signature,
            &id
        ));
        assert!(!verify_vote_sig(
            &hash,
            &prop.public_key,
            &prop.signature,
            &id
        ));
        assert!(verify_proposal_sig(
            &hash,
            &prop.public_key,
            &prop.signature,
            &id
        ));
    }

    #[test]
    fn verify_rejects_garbage() {
        assert!(!verify_vote_sig(&[0; 32], &[0u8; 32], &[0u8; 64], &[0; 32]));
        let s = signer(4);
        let vk = ConsensusSigner::verifying_key(&s);
        let id = validator_id_of(&vk);
        assert!(!verify_vote_sig(&[0; 32], &vk, &[0u8; 4627], &id));
        assert!(!verify_vote_sig(&[0; 32], &vk, &[], &id));
    }

    #[test]
    fn signing_failure_is_reported() {
        let identity = NodeIdentity::new(
            "ZxTest".into(),
            [0; 32],
            vec![],
            std::sync::Arc::new(|_: &[u8]| Err(grid_service::ServiceError::Other("no key".into()))),
        );
        assert!(sign_vote(&identity, &[0; 32]).is_err());
    }
}
