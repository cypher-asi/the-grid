//! The GRID-facing API: seal, prove, open and verify against an append.

use grid_core::{
    CiphertextHash, MAX_SHAPE_PROOF_BYTES, ProgramId, ProofSystem, SchemaHash, SectorId, ShapeProof,
};
use grid_crypto::SectorKey;
use grid_proof::{ProofError, ProofVerifier, ShapeStatement};
use grid_proof_stark::air::ShapeAir;
use grid_proof_stark::cipher::{Nonce, encode_plaintext};
use grid_proof_stark::config::{FriSettings, encode_proof, log_height, prove_shape, stark_config};
use grid_proof_stark::params::{Bucket, PUB_DIGEST, Val};
use grid_proof_stark::trace::{PaddingClaim, build_trace_with_claim};
use grid_proof_stark::{
    CIPHERTEXT_HASH_LEN, StarkShapeVerifier, ciphertext_hash, expand_key, open, seal,
    seal_and_prove, sector_ids,
};
use p3_field::PrimeCharacteristicRing;
use rand::SeedableRng;
use rand::rngs::ChaCha20Rng;

fn program() -> ProgramId {
    ProgramId::from_descriptor_bytes(b"stark test program")
}

fn sector() -> SectorId {
    SectorId::from_bytes(b"stark/test/sector".to_vec())
}

fn key(byte: u8) -> SectorKey {
    SectorKey::from_bytes([byte; 32])
}

fn verifier() -> StarkShapeVerifier {
    StarkShapeVerifier::new().expect("verifier builds")
}

fn verify(
    blob: &[u8],
    program: &ProgramId,
    sector: &SectorId,
    proof: &ShapeProof,
) -> Result<(), ProofError> {
    let statement = ShapeStatement {
        program_id: program,
        sector_id: sector,
        entry: blob,
        layout: None,
    };
    verifier().verify(&statement, proof).map(|_| ())
}

fn sealed(content: &[u8]) -> (Vec<u8>, ShapeProof) {
    seal_and_prove(content, &key(1), &program(), &sector()).expect("proves")
}

#[test]
fn sealed_entries_open_and_verify_in_both_buckets() {
    for content in [b"short".to_vec(), vec![7u8; 3000]] {
        let (blob, proof) = sealed(&content);
        assert_eq!(proof.proof_system, ProofSystem::Stark);
        assert_eq!(proof.ciphertext_hash.len(), CIPHERTEXT_HASH_LEN);
        assert!(proof.proof_bytes.len() <= MAX_SHAPE_PROOF_BYTES);
        assert_eq!(verify(&blob, &program(), &sector(), &proof), Ok(()));
        assert_eq!(
            open(&blob, &key(1), &program(), &sector()).expect("opens"),
            content
        );
    }
}

#[test]
fn key_expansion_and_sector_binding_are_deterministic_and_distinct() {
    assert_eq!(
        expand_key(&key(1)).expect("key"),
        expand_key(&key(1)).expect("key")
    );
    assert_ne!(
        expand_key(&key(1)).expect("key"),
        expand_key(&key(2)).expect("key")
    );
    let a = sector_ids(&program(), &sector());
    assert_eq!(a, sector_ids(&program(), &sector()));
    let longer = SectorId::from_bytes(b"stark/test/sector/".to_vec());
    assert_ne!(a.sector, sector_ids(&program(), &longer).sector);
    assert_eq!(
        a.sector,
        sector_ids(&ProgramId::from([0; 32]), &sector()).sector
    );
}

#[test]
fn open_fails_for_the_wrong_key_or_ids() {
    let blob = seal(b"secret", &key(1), &program(), &sector()).expect("seals");
    assert!(open(&blob, &key(2), &program(), &sector()).is_err());
    let other = SectorId::from_bytes(b"other".to_vec());
    assert!(open(&blob, &key(1), &program(), &other).is_err());
    assert_eq!(
        open(&blob, &key(1), &program(), &sector()).expect("opens"),
        b"secret"
    );
}

#[test]
fn content_over_the_largest_bucket_is_refused() {
    let too_big = vec![0u8; Bucket::FourK.capacity_bytes() + 1];
    assert!(seal(&too_big, &key(1), &program(), &sector()).is_err());
}

#[test]
fn a_proof_for_a_blob_under_another_key_is_rejected() {
    let (_, proof) = sealed(b"same content");
    let (other_blob, _) =
        seal_and_prove(b"same content", &key(2), &program(), &sector()).expect("proves");
    assert_eq!(
        verify(&other_blob, &program(), &sector(), &proof),
        Err(ProofError::CiphertextHashMismatch)
    );
    // Even with the hash claim fixed up, the proof is for another statement.
    let fixed = ShapeProof {
        ciphertext_hash: ciphertext_hash(&other_blob, &program(), &sector()).expect("hashes"),
        ..proof
    };
    assert!(matches!(
        verify(&other_blob, &program(), &sector(), &fixed),
        Err(ProofError::VerificationFailed { .. })
    ));
}

#[test]
fn a_proof_for_another_program_or_sector_is_rejected() {
    let (blob, proof) = sealed(b"bound");
    let other_program = ProgramId::from_descriptor_bytes(b"other program");
    let other_sector = SectorId::from_bytes(b"stark/test/other".to_vec());
    for (program, sector) in [(other_program, sector()), (program(), other_sector)] {
        let rehashed = ShapeProof {
            ciphertext_hash: ciphertext_hash(&blob, &program, &sector).expect("hashes"),
            ..proof.clone()
        };
        assert_eq!(
            verify(&blob, &program, &sector, &proof),
            Err(ProofError::CiphertextHashMismatch)
        );
        assert!(matches!(
            verify(&blob, &program, &sector, &rehashed),
            Err(ProofError::VerificationFailed { .. })
        ));
    }
}

#[test]
fn bucket_claims_must_match_the_blob() {
    let (blob, proof) = sealed(b"small");
    let wrong_bucket = ShapeProof {
        size_bucket: 4096,
        ..proof.clone()
    };
    assert!(matches!(
        verify(&blob, &program(), &sector(), &wrong_bucket),
        Err(ProofError::InvalidProofFormat { .. })
    ));
    let mut short = blob.clone();
    short.truncate(blob.len() - 4);
    assert!(matches!(
        verify(&short, &program(), &sector(), &proof),
        Err(ProofError::CiphertextMalformed { .. })
    ));
}

#[test]
fn tampered_blob_hash_or_proof_is_rejected() {
    let (blob, proof) = sealed(b"tamper");
    let mut bad_blob = blob.clone();
    bad_blob[100] ^= 1;
    assert!(verify(&bad_blob, &program(), &sector(), &proof).is_err());

    let mut bad_hash = proof.clone();
    bad_hash.ciphertext_hash.0[0] ^= 1;
    assert_eq!(
        verify(&blob, &program(), &sector(), &bad_hash),
        Err(ProofError::CiphertextHashMismatch)
    );

    let mut bad_proof = proof.clone();
    let at = bad_proof.proof_bytes.len() / 2;
    bad_proof.proof_bytes[at] ^= 0x40;
    assert!(verify(&blob, &program(), &sector(), &bad_proof).is_err());
}

#[test]
fn oversized_wrong_system_or_schema_claims_are_rejected() {
    let (blob, proof) = sealed(b"claims");
    let oversized = ShapeProof {
        proof_bytes: vec![0; MAX_SHAPE_PROOF_BYTES + 1],
        ..proof.clone()
    };
    assert!(matches!(
        verify(&blob, &program(), &sector(), &oversized),
        Err(ProofError::InvalidProofFormat { .. })
    ));
    let none = ShapeProof {
        proof_system: ProofSystem::None,
        ..proof.clone()
    };
    assert!(matches!(
        verify(&blob, &program(), &sector(), &none),
        Err(ProofError::WrongProofSystem { .. })
    ));
    let schema = ShapeProof {
        schema_hash: SchemaHash(vec![1; 32]),
        ..proof
    };
    assert!(matches!(
        verify(&blob, &program(), &sector(), &schema),
        Err(ProofError::InvalidProofFormat { .. })
    ));
}

/// A writer that encrypts malformed padding cannot get a proof that
/// verifies: the prover fails, or the proof is rejected.
#[test]
fn malformed_padding_never_yields_a_valid_proof() {
    let bucket = Bucket::OneK;
    let fri = FriSettings::PRODUCTION;
    let air = ShapeAir::new(bucket, log_height(bucket, &fri)).expect("air");
    let ids = sector_ids(&program(), &sector());
    let elems = expand_key(&key(1)).expect("key");
    let mut rng = ChaCha20Rng::seed_from_u64(5);
    let nonce = Nonce::random(&mut rng);

    let mut stray_byte = encode_plaintext(b"abcd", bucket).expect("fits");
    stray_byte[2] += Val::from_u32(0x0100);
    let mut stray_elem = encode_plaintext(b"abcd", bucket).expect("fits");
    stray_elem[40] = Val::ONE;
    let mut wrong_len = encode_plaintext(b"abcdef", bucket).expect("fits");
    wrong_len[0] = Val::from_u32(5);
    let mut negative = encode_plaintext(b"", bucket).expect("fits");
    negative[0] = Val::NEG_ONE;
    let mut oversized = encode_plaintext(b"", bucket).expect("fits");
    oversized[0] = Val::from_usize(bucket.capacity_bytes() + 3);
    let cases = [
        (stray_byte, PaddingClaim::honest(4)),
        (stray_elem, PaddingClaim::honest(4)),
        (wrong_len, PaddingClaim::honest(6)),
        (
            negative,
            PaddingClaim {
                used: 1,
                unused_bytes: 1,
            },
        ),
        (oversized, PaddingClaim::honest(0)),
    ];
    for (i, (pt, claim)) in cases.into_iter().enumerate() {
        let instance =
            build_trace_with_claim(&air, &ids, &elems, &nonce, &pt, claim).expect("builds");
        let blob = instance.sealed.to_bytes();
        let digest =
            grid_proof_stark::cipher::elements_to_bytes(&instance.public_values[PUB_DIGEST..]);
        let config = stark_config(&fri, bucket, &[]).expect("config");
        let Ok(stark_proof) = prove_shape(&config, &air, instance) else {
            continue;
        };
        let proof = ShapeProof {
            proof_system: ProofSystem::Stark,
            ciphertext_hash: CiphertextHash(digest),
            proof_bytes: encode_proof(&stark_proof).expect("encodes"),
            schema_hash: SchemaHash(Vec::new()),
            size_bucket: bucket.nominal(),
        };
        assert!(
            verify(&blob, &program(), &sector(), &proof).is_err(),
            "case {i}"
        );
    }
}

/// Prints proof size and timings; run with
/// `cargo test -p grid-proof-stark --release -- --ignored --nocapture measure`.
#[test]
#[ignore = "measurement, not a check"]
fn measure_proof_size_and_time() {
    for (bucket, len) in [(Bucket::OneK, 1000), (Bucket::FourK, 4000)] {
        let mut sizes = Vec::new();
        let mut prove_ms = Vec::new();
        let mut verify_ms = Vec::new();
        for _ in 0..5 {
            let start = std::time::Instant::now();
            let (blob, proof) = sealed(&vec![3u8; len]);
            prove_ms.push(start.elapsed().as_millis());
            sizes.push(proof.proof_bytes.len());
            let start = std::time::Instant::now();
            verify(&blob, &program(), &sector(), &proof).expect("verifies");
            verify_ms.push(start.elapsed().as_millis());
        }
        println!(
            "{bucket:?}: blob {} B, proof bytes {sizes:?}, prove ms {prove_ms:?}, verify ms {verify_ms:?}",
            bucket.blob_len()
        );
    }
}
