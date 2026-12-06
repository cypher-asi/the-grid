//! Schema conformance: fixed layouts in the AIR and end to end.

use std::panic::{AssertUnwindSafe, catch_unwind};

use grid_core::{
    FieldRows, FieldValue, FixedLayout, LayoutField, LayoutKind, ProgramId, SchemaHash, SectorId,
    ShapeProof,
};
use grid_crypto::SectorKey;
use grid_proof::{ProofError, ProofVerifier, ShapeStatement};
use grid_proof_stark::air::ShapeAir;
use grid_proof_stark::cipher::encode_plaintext;
use grid_proof_stark::params::{Bucket, Val};
use grid_proof_stark::trace::{PaddingClaim, build_trace_with_claim};
use grid_proof_stark::{StarkShapeVerifier, open_record, seal_and_prove, seal_and_prove_record};
use p3_air::check_constraints;
use p3_field::PrimeCharacteristicRing;

use crate::common::{ids, min_log_height, secrets};

fn layout() -> FixedLayout {
    let field = |key: &str, kind, optional| LayoutField {
        key: key.into(),
        kind,
        optional,
    };
    FixedLayout {
        name: "note".into(),
        version: 1,
        fields: vec![
            field("n", LayoutKind::U64, false),
            field("flag", LayoutKind::Bool, true),
            field("tag", LayoutKind::Bytes(FieldRows::Fixed(1)), true),
            field("body", LayoutKind::Text(FieldRows::Rest), false),
        ],
    }
}

fn record(body: &str) -> Vec<FieldValue> {
    vec![
        FieldValue::U64(1 << 50),
        FieldValue::Bool(true),
        FieldValue::Bytes(vec![1, 2, 3, 4]),
        FieldValue::Text(body.into()),
    ]
}

/// Plaintext elements of a record in the 1 KB bucket.
fn plaintext(values: &[FieldValue]) -> Vec<Val> {
    let plan = layout().plan(Bucket::OneK.blocks()).expect("fits");
    let content = plan.encode(values).expect("encodes");
    encode_plaintext(&content, Bucket::OneK).expect("fits")
}

fn satisfies(pt: &[Val]) -> bool {
    let air =
        ShapeAir::with_layout(Bucket::OneK, min_log_height(Bucket::OneK), &layout()).expect("air");
    let (key, nonce) = secrets(21);
    let claim = PaddingClaim::honest(Bucket::OneK.capacity_bytes());
    let instance = build_trace_with_claim(&air, &ids(), &key, &nonce, pt, claim).expect("builds");
    catch_unwind(AssertUnwindSafe(|| {
        check_constraints(&air, &instance.trace, &instance.public_values);
    }))
    .is_ok()
}

#[test]
fn honest_records_satisfy_the_layout() {
    let long = "x".repeat(Bucket::OneK.capacity_bytes() - 4 * 36 - 3);
    for body in ["", "hi", "abcd", long.as_str()] {
        assert!(
            satisfies(&plaintext(&record(body))),
            "body of {}",
            body.len()
        );
    }
    let sparse = [
        FieldValue::U64(0),
        FieldValue::Absent,
        FieldValue::Absent,
        FieldValue::Text(String::new()),
    ];
    assert!(satisfies(&plaintext(&sparse)));
}

/// Plaintext element index of `slot` in layout row `row`.
const fn at(row: usize, slot: usize) -> usize {
    12 * row + slot
}

#[test]
fn malformed_records_violate_the_layout() {
    let honest = plaintext(&record("hello"));
    let cases: [(&str, usize, Val); 9] = [
        (
            "u64 top limb over 16 bits",
            at(1, 2),
            Val::from_u32(1 << 16),
        ),
        ("bool of 2", at(2, 1), Val::from_u32(2)),
        ("presence of 2", at(2, 0), Val::from_u32(2)),
        ("reserved slot", at(0, 4), Val::ONE),
        ("unused slot of a u64 row", at(1, 5), Val::ONE),
        (
            "byte after a field's length",
            at(3, 3),
            Val::from_u32(0x04_0000),
        ),
        ("length beyond the capacity", at(3, 1), Val::from_u32(31)),
        ("element over 24 bits", at(4, 5), Val::from_u32(1 << 24)),
        ("stray body byte", at(4, 4), Val::from_u32(0x0100)),
    ];
    for (label, index, value) in cases {
        let mut pt = honest.clone();
        pt[index] = value;
        assert!(!satisfies(&pt), "{label}");
    }
    let mut shorter = honest.clone();
    shorter[at(4, 0)] = Val::from_u32(4);
    assert!(!satisfies(&shorter), "length shorter than the data");
    let mut header = honest.clone();
    header[0] = Val::from_u32(30);
    assert!(!satisfies(&header), "header must be the layout's");

    let absent = [
        FieldValue::U64(0),
        FieldValue::Absent,
        FieldValue::Absent,
        FieldValue::Text(String::new()),
    ];
    let mut pt = plaintext(&absent);
    pt[at(2, 1)] = Val::ONE;
    assert!(!satisfies(&pt), "absent field with a value");
}

fn program() -> ProgramId {
    ProgramId::from_descriptor_bytes(b"schema test program")
}

fn sector() -> SectorId {
    SectorId::from_bytes(b"schema/test".to_vec())
}

fn verify(blob: &[u8], layout: Option<&FixedLayout>, proof: &ShapeProof) -> Result<(), ProofError> {
    let (program, sector) = (program(), sector());
    let statement = ShapeStatement {
        program_id: &program,
        sector_id: &sector,
        entry: blob,
        layout,
    };
    StarkShapeVerifier::new()
        .expect("verifier")
        .verify(&statement, proof)
        .map(|_| ())
}

#[test]
fn records_prove_verify_and_open_in_both_buckets() {
    let key = SectorKey::from_bytes([4; 32]);
    for body in ["short", &"y".repeat(2000)] {
        let values = record(body);
        let (blob, proof) =
            seal_and_prove_record(&layout(), &values, &key, &program(), &sector()).expect("proves");
        assert_eq!(proof.schema_hash.as_ref(), layout().hash().as_slice());
        assert_eq!(verify(&blob, Some(&layout()), &proof), Ok(()));
        assert_eq!(
            open_record(&layout(), &blob, &key, &program(), &sector()).expect("opens"),
            values
        );
    }
}

#[test]
fn schema_claims_must_match_the_program_layout() {
    let key = SectorKey::from_bytes([4; 32]);
    let (blob, proof) = seal_and_prove_record(&layout(), &record("a"), &key, &program(), &sector())
        .expect("proves");
    assert!(
        matches!(
            verify(&blob, None, &proof),
            Err(ProofError::InvalidProofFormat { .. })
        ),
        "layout proof on a program without layout"
    );
    let mut other = layout();
    other.version = 2;
    assert!(matches!(
        verify(&blob, Some(&other), &proof),
        Err(ProofError::InvalidProofFormat { .. })
    ));
    let relabeled = ShapeProof {
        schema_hash: SchemaHash(other.hash().to_vec()),
        ..proof
    };
    assert!(matches!(
        verify(&blob, Some(&other), &relabeled),
        Err(ProofError::VerificationFailed { .. })
    ));

    // A plain shape proof cannot pass as a layout proof.
    let (plain_blob, plain) =
        seal_and_prove(b"not a record", &key, &program(), &sector()).expect("proves");
    let claimed = ShapeProof {
        schema_hash: SchemaHash(layout().hash().to_vec()),
        ..plain
    };
    assert!(matches!(
        verify(&plain_blob, Some(&layout()), &claimed),
        Err(ProofError::VerificationFailed { .. })
    ));
}

#[test]
fn records_that_fit_no_bucket_are_refused() {
    let key = SectorKey::from_bytes([4; 32]);
    let too_long = record(&"z".repeat(Bucket::FourK.capacity_bytes()));
    assert!(seal_and_prove_record(&layout(), &too_long, &key, &program(), &sector()).is_err());
    let mut missing = record("a");
    missing[0] = FieldValue::Absent;
    assert!(seal_and_prove_record(&layout(), &missing, &key, &program(), &sector()).is_err());
}
