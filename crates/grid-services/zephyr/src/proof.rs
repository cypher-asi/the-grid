//! Spend proof checks (PQ Phase 5, p5-zephyr-spend).
//!
//! A spend transaction carries a STARK spend proof
//! (`grid_proof_stark::spend`) whose public values are the transaction's
//! own input commitment, nullifier and two output commitments, with a hash
//! of the outputs bound into its transcript ([`outputs_binding`]). Nothing
//! public is taken from anywhere else.

use std::collections::HashSet;

use grid_programs_zephyr::{Block, NoteCommitment, NoteOutput, Nullifier, SpendTransaction};
use grid_proof_stark::spend::{prove_spend, Note, SpendKey, SpendStatement, SpendVerifier};
use grid_proof_stark::StarkError;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};

/// Outputs per spend: the payment and the change.
pub const SPEND_OUTPUTS: usize = 2;
/// Verified transaction hashes kept before the cache is cleared.
const MAX_VERIFIED_CACHE: usize = 65_536;

/// Hash of the outputs (commitment and note data) bound into the proof.
pub fn outputs_binding(outputs: &[NoteOutput]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"grid/zephyr/outputs/v1");
    hasher.update((outputs.len() as u64).to_le_bytes());
    for output in outputs {
        hasher.update(output.commitment.0);
        hasher.update((output.encrypted_data.len() as u64).to_le_bytes());
        hasher.update(&output.encrypted_data);
    }
    hasher.finalize().into()
}

/// Build a proved spend of `input` (owned by `key`) into two outputs, each
/// a note and the encrypted note data for its recipient.
pub fn prove_transaction(
    key: &SpendKey,
    input: &Note,
    outputs: [(Note, Vec<u8>); SPEND_OUTPUTS],
) -> Result<SpendTransaction, StarkError> {
    let mut notes = Vec::with_capacity(SPEND_OUTPUTS);
    let mut tx_outputs = Vec::with_capacity(SPEND_OUTPUTS);
    for (note, encrypted_data) in outputs {
        tx_outputs.push(NoteOutput {
            commitment: NoteCommitment(note.commitment()?),
            encrypted_data,
        });
        notes.push(note);
    }
    let notes: [Note; SPEND_OUTPUTS] = notes
        .try_into()
        .map_err(|_| StarkError::Proving("two outputs expected".into()))?;
    let (statement, proof) = prove_spend(key, input, &notes, outputs_binding(&tx_outputs))?;
    Ok(SpendTransaction {
        input_commitment: NoteCommitment(statement.input_commitment),
        nullifier: Nullifier(statement.nullifier),
        outputs: tx_outputs,
        proof,
    })
}

/// The statement a transaction claims, or `None` when it has the wrong
/// number of outputs.
pub fn statement_of(tx: &SpendTransaction) -> Option<SpendStatement> {
    let [first, second] = tx.outputs.as_slice() else {
        return None;
    };
    Some(SpendStatement {
        input_commitment: tx.input_commitment.0,
        nullifier: tx.nullifier.0,
        outputs: [first.commitment.0, second.commitment.0],
        outputs_binding: outputs_binding(&tx.outputs),
    })
}

/// Verifies spend proofs, remembering transactions already verified so a
/// proof seen at ingest is not checked again in a proposal.
pub struct SpendChecker {
    verifier: SpendVerifier,
    verified: Mutex<HashSet<[u8; 32]>>,
}

impl SpendChecker {
    pub fn new() -> Result<Self, StarkError> {
        Ok(Self {
            verifier: SpendVerifier::new()?,
            verified: Mutex::new(HashSet::new()),
        })
    }

    /// Whether `tx` carries a valid spend proof for its own fields.
    pub fn check(&self, tx: &SpendTransaction) -> bool {
        let Some(hash) = tx_hash(tx) else {
            return false;
        };
        if self.verified.lock().contains(&hash) {
            return true;
        }
        let Some(statement) = statement_of(tx) else {
            return false;
        };
        if self.verifier.verify(&statement, &tx.proof).is_err() {
            return false;
        }
        let mut verified = self.verified.lock();
        if verified.len() >= MAX_VERIFIED_CACHE {
            verified.clear();
        }
        verified.insert(hash);
        true
    }
}

/// Index of the first transaction in `block` whose spend proof fails, or
/// `None` when every proof verifies. A proposal with a failing proof is
/// rejected.
pub fn first_invalid_spend(checker: &SpendChecker, block: &Block) -> Option<usize> {
    block.transactions.iter().position(|tx| !checker.check(tx))
}

fn tx_hash(tx: &SpendTransaction) -> Option<[u8; 32]> {
    let bytes = grid_core::encode_canonical(tx).ok()?;
    Some(Sha256::digest(&bytes).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> SpendKey {
        SpendKey::from_bytes(&[byte; 32]).expect("key")
    }

    fn valid_tx() -> SpendTransaction {
        let owner = key(1);
        let input = Note::new(100, owner.public_key()).expect("note");
        let pay = Note::new(60, key(2).public_key()).expect("note");
        let change = Note::new(40, owner.public_key()).expect("note");
        prove_transaction(&owner, &input, [(pay, vec![1; 16]), (change, vec![2; 16])])
            .expect("proves")
    }

    #[test]
    fn valid_spends_pass_and_tampered_fields_fail() {
        let checker = SpendChecker::new().expect("checker");
        let tx = valid_tx();
        assert!(checker.check(&tx));
        assert!(checker.check(&tx), "cached");

        let mut wrong_nullifier = tx.clone();
        wrong_nullifier.nullifier.0[0] ^= 1;
        let mut swapped_data = tx.clone();
        swapped_data.outputs[0].encrypted_data = vec![9; 16];
        let mut one_output = tx.clone();
        one_output.outputs.pop();
        let mut no_proof = tx.clone();
        no_proof.proof.clear();
        let mut wrong_output = tx;
        wrong_output.outputs[1].commitment.0[5] ^= 1;
        for (label, bad) in [
            ("nullifier", wrong_nullifier),
            ("note data", swapped_data),
            ("one output", one_output),
            ("no proof", no_proof),
            ("output commitment", wrong_output),
        ] {
            assert!(!checker.check(&bad), "{label}");
        }
    }
}
