//! End-to-end proving and verification in zero-knowledge mode, with the
//! production parameters.

use grid_proof_stark::StarkError;
use grid_proof_stark::air::ShapeAir;
use grid_proof_stark::config::{
    FriSettings, decode_proof, encode_proof, log_height, prove_shape, stark_config, verify_shape,
};
use grid_proof_stark::params::{Bucket, PUB_DIGEST, PUB_PROGRAM, PUB_SECTOR, Val};
use grid_proof_stark::trace::build_trace;
use p3_field::PrimeCharacteristicRing;

use crate::common::{content, ids, secrets};

const FRI: FriSettings = FriSettings::PRODUCTION;

fn air(bucket: Bucket) -> ShapeAir {
    ShapeAir::new(bucket, log_height(bucket, &FRI)).expect("height fits")
}

fn proof_bytes(bucket: Bucket, seed: u64, len: usize) -> (Vec<u8>, Vec<Val>) {
    let air = air(bucket);
    let (key, nonce) = secrets(seed);
    let instance = build_trace(&air, &ids(), &key, &nonce, &content(len)).expect("builds");
    let public = instance.public_values.clone();
    let config = stark_config(&FRI, bucket, &[]).expect("config");
    let proof = prove_shape(&config, &air, instance).expect("proves");
    (encode_proof(&proof).expect("encodes"), public)
}

fn check(bucket: Bucket, bytes: &[u8], public: &[Val]) -> Result<(), StarkError> {
    let config = stark_config(&FRI, bucket, &[])?;
    let proof = decode_proof(bytes)?;
    verify_shape(&config, &air(bucket), &proof, public)
}

#[test]
fn honest_proofs_verify_for_both_buckets() {
    for bucket in Bucket::ALL {
        let (bytes, public) = proof_bytes(bucket, 11, 700);
        assert_eq!(check(bucket, &bytes, &public), Ok(()), "{bucket:?}");
    }
}

#[test]
fn wrong_program_sector_or_hash_is_rejected() {
    let (bytes, public) = proof_bytes(Bucket::OneK, 12, 64);
    for index in [
        PUB_PROGRAM,
        PUB_PROGRAM + 10,
        PUB_SECTOR,
        PUB_DIGEST,
        PUB_DIGEST + 11,
    ] {
        let mut wrong = public.clone();
        wrong[index] += Val::ONE;
        assert!(
            check(Bucket::OneK, &bytes, &wrong).is_err(),
            "index {index}"
        );
    }
}

#[test]
fn proof_does_not_verify_for_another_bucket() {
    let (bytes, public) = proof_bytes(Bucket::OneK, 13, 10);
    assert!(check(Bucket::FourK, &bytes, &public).is_err());
}

#[test]
fn tampered_proof_bytes_are_rejected_without_panicking() {
    let (bytes, public) = proof_bytes(Bucket::OneK, 14, 10);
    for at in [0, 1, 9, bytes.len() / 3, bytes.len() / 2, bytes.len() - 5] {
        let mut bad = bytes.clone();
        bad[at] ^= 0x5A;
        assert!(check(Bucket::OneK, &bad, &public).is_err(), "byte {at}");
    }
    assert!(check(Bucket::OneK, &bytes[..bytes.len() / 2], &public).is_err());
}

#[test]
fn proofs_are_randomized_and_hiding() {
    let (a, public_a) = proof_bytes(Bucket::OneK, 15, 100);
    let (b, public_b) = proof_bytes(Bucket::OneK, 15, 100);
    assert_eq!(public_a, public_b, "same witness, same statement");
    assert_ne!(a, b, "hiding commitments and masks must differ per proof");
    let proof = decode_proof(&a).expect("decodes");
    assert!(
        proof.commitments.random.is_some(),
        "zk randomizer committed"
    );
    assert!(proof.opened_values.random.is_some(), "zk randomizer opened");
}
