use super::*;

fn key(byte: u8) -> SpendKey {
    SpendKey::from_bytes(&[byte; 32]).expect("key")
}

fn spend(value: u64, split: u64) -> (SpendKey, Note, [Note; 2]) {
    let owner = key(1);
    let input = Note::new(value, owner.public_key()).expect("note");
    let outputs = [
        Note::new(split, key(2).public_key()).expect("note"),
        Note::new(value - split, owner.public_key()).expect("note"),
    ];
    (owner, input, outputs)
}

fn verifier() -> SpendVerifier {
    SpendVerifier::new().expect("verifier")
}

#[test]
fn a_valid_spend_verifies_and_matches_the_native_hashes() {
    let (owner, input, outputs) = spend(1_000, 400);
    let (statement, proof) = prove_spend(&owner, &input, &outputs, [7; 32]).expect("proves");
    assert_eq!(statement.input_commitment, input.commitment().expect("c"));
    assert_eq!(
        statement.nullifier,
        nullifier(&owner, &statement.input_commitment).expect("n")
    );
    assert_eq!(statement.outputs[0], outputs[0].commitment().expect("c0"));
    assert_eq!(verifier().verify(&statement, &proof), Ok(()));
}

#[test]
fn wrong_public_values_or_binding_are_rejected() {
    let (owner, input, outputs) = spend(u64::MAX, 1 << 40);
    let (statement, proof) = prove_spend(&owner, &input, &outputs, [7; 32]).expect("proves");
    let other = Note::new(5, key(3).public_key())
        .expect("note")
        .commitment()
        .expect("c");
    let mut cases = Vec::new();
    let mut s = statement.clone();
    s.nullifier = other;
    cases.push(("nullifier", s));
    let mut s = statement.clone();
    s.input_commitment = other;
    cases.push(("input commitment", s));
    let mut s = statement.clone();
    s.outputs[1] = other;
    cases.push(("output commitment", s));
    let mut s = statement.clone();
    s.outputs_binding = [8; 32];
    cases.push(("outputs binding", s));
    for (label, s) in cases {
        assert!(verifier().verify(&s, &proof).is_err(), "{label}");
    }
}

#[test]
fn tampered_or_oversized_proofs_are_rejected() {
    let (owner, input, outputs) = spend(10, 3);
    let (statement, proof) = prove_spend(&owner, &input, &outputs, [0; 32]).expect("proves");
    for at in [0, 3, proof.len() / 2, proof.len() - 3] {
        let mut bad = proof.clone();
        bad[at] ^= 0x21;
        assert!(verifier().verify(&statement, &bad).is_err(), "byte {at}");
    }
    assert!(verifier().verify(&statement, &[]).is_err());
    let oversized = vec![0u8; MAX_SPEND_PROOF_BYTES + 1];
    assert!(verifier().verify(&statement, &oversized).is_err());
}

#[test]
fn unbalanced_or_foreign_spends_are_refused_by_the_prover() {
    let (owner, input, mut outputs) = spend(10, 3);
    outputs[1].value += 1;
    assert!(prove_spend(&owner, &input, &outputs, [0; 32]).is_err());
    let (_, input, outputs) = spend(10, 3);
    assert!(prove_spend(&key(9), &input, &outputs, [0; 32]).is_err());
}

/// A cheating prover that skips the native checks still cannot get a
/// proof that verifies: unbalanced values and a u64 overflow both break
/// the balance constraints.
#[test]
fn unbalanced_or_overflowing_traces_do_not_verify() {
    let owner = key(1);
    let cases = [(10, 3, 8), (1, u64::MAX, 2)];
    for (input_value, a, b) in cases {
        let input = Note::new(input_value, owner.public_key()).expect("note");
        let outputs = [
            Note::new(a, owner.public_key()).expect("note"),
            Note::new(b, owner.public_key()).expect("note"),
        ];
        let (trace, statement) = build_trace(&owner, &input, &outputs, [0; 32]).expect("trace");
        let air = SpendAir::new().expect("air");
        let config = stark_config_with(&FriSettings::PRODUCTION, separator(&[0; 32])).expect("cfg");
        let public = public_values(&statement).expect("public");
        let proved = catch_unwind(AssertUnwindSafe(|| prove(&config, &air, trace, &public)));
        let Ok(Ok(proof)) = proved else {
            continue;
        };
        let bytes = encode_proof(&proof).expect("encodes");
        assert!(
            verifier().verify(&statement, &bytes).is_err(),
            "{input_value} = {a} + {b}"
        );
    }
}

#[test]
fn notes_round_trip_through_their_parts() {
    let note = Note::new(42, key(1).public_key()).expect("note");
    let back = Note::from_parts(42, note.owner, &note.blinding_bytes()).expect("parts");
    assert_eq!(back, note);
    assert!(Note::from_parts(42, note.owner, &[0xFF; 32]).is_err());
}

/// Prints spend proof size and timings; run with
/// `cargo test -p grid-proof-stark --release --lib -- --ignored --nocapture measure_spend`.
#[test]
#[ignore = "measurement, not a check"]
fn measure_spend_proof() {
    for _ in 0..3 {
        let (owner, input, outputs) = spend(1_000, 400);
        let start = std::time::Instant::now();
        let (statement, proof) = prove_spend(&owner, &input, &outputs, [7; 32]).expect("proves");
        let prove_ms = start.elapsed().as_millis();
        let start = std::time::Instant::now();
        verifier().verify(&statement, &proof).expect("verifies");
        println!(
            "spend proof {} B, prove {prove_ms} ms, verify {} ms",
            proof.len(),
            start.elapsed().as_millis()
        );
    }
}
