//! The AIR accepts honest traces and rejects malformed padding.

use std::panic::{AssertUnwindSafe, catch_unwind};

use grid_proof_stark::air::{ShapeAir, col, perm_out};
use grid_proof_stark::cipher::{ciphertext_hash, encode_plaintext, permutation};
use grid_proof_stark::params::{Bucket, Val, WIDTH};
use grid_proof_stark::trace::{Instance, PaddingClaim, build_trace, build_trace_with_claim};
use p3_air::check_constraints;
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_symmetric::Permutation;

use crate::common::{air, content, ids, secrets};

fn satisfies(air: &ShapeAir, instance: &Instance) -> bool {
    catch_unwind(AssertUnwindSafe(|| {
        check_constraints(air, &instance.trace, &instance.public_values);
    }))
    .is_ok()
}

fn malformed(bucket: Bucket, pt: &[Val], claim: PaddingClaim) -> bool {
    let air = air(bucket);
    let (key, nonce) = secrets(3);
    let instance = build_trace_with_claim(&air, &ids(), &key, &nonce, pt, claim).expect("builds");
    !satisfies(&air, &instance)
}

#[test]
fn air_permutation_matches_published_poseidon2() {
    let air = air(Bucket::OneK);
    let (key, nonce) = secrets(1);
    let instance = build_trace(&air, &ids(), &key, &nonce, b"perm check").expect("builds");
    let perm = permutation();
    let t = &instance.trace;
    for row in 0..Bucket::OneK.used_rows() {
        let at = |c: usize| t.values[row * col::NUM_COLS + c];
        for base in [col::E, col::H] {
            let mut state: [Val; WIDTH] = core::array::from_fn(|j| at(base + j));
            perm.permute_mut(&mut state);
            let out: [Val; WIDTH] = core::array::from_fn(|j| at(perm_out(base) + j));
            assert_eq!(state, out, "row {row}, base {base}");
        }
    }
}

#[test]
fn honest_traces_satisfy_the_air() {
    for bucket in Bucket::ALL {
        let air = air(bucket);
        for len in [0, 1, 2, 3, 4, 500, bucket.capacity_bytes()] {
            let (key, nonce) = secrets(len as u64);
            let instance = build_trace(&air, &ids(), &key, &nonce, &content(len)).expect("builds");
            assert!(satisfies(&air, &instance), "{bucket:?} len {len}");
            let digest = ciphertext_hash(&instance.sealed, &ids());
            assert_eq!(&instance.public_values[22..], &digest[..]);
        }
    }
}

#[test]
fn wrong_public_values_violate_the_air() {
    let air = air(Bucket::OneK);
    let (key, nonce) = secrets(2);
    let honest = build_trace(&air, &ids(), &key, &nonce, b"bind me").expect("builds");
    for index in [0, 11, 22, 33] {
        let mut instance = build_trace(&air, &ids(), &key, &nonce, b"bind me").expect("builds");
        instance.public_values[index] += Val::ONE;
        assert!(!satisfies(&air, &instance), "public value {index}");
    }
    assert!(satisfies(&air, &honest));
}

#[test]
fn non_zero_byte_after_content_is_rejected() {
    let mut pt = encode_plaintext(b"abcd", Bucket::OneK).expect("fits");
    pt[2] += Val::from_u32(0x0100);
    assert!(malformed(Bucket::OneK, &pt, PaddingClaim::honest(4)));
}

#[test]
fn non_zero_element_after_content_is_rejected() {
    let mut pt = encode_plaintext(b"abcd", Bucket::OneK).expect("fits");
    pt[40] = Val::ONE;
    assert!(malformed(Bucket::OneK, &pt, PaddingClaim::honest(4)));
    // Claiming the stray element is content does not help: the length disagrees.
    let claim = PaddingClaim {
        used: 41,
        unused_bytes: 0,
    };
    assert!(malformed(Bucket::OneK, &pt, claim));
}

#[test]
fn length_header_must_match_the_content() {
    let mut pt = encode_plaintext(b"abcdef", Bucket::OneK).expect("fits");
    pt[0] = Val::from_u32(5);
    assert!(malformed(Bucket::OneK, &pt, PaddingClaim::honest(6)));
    assert!(malformed(Bucket::OneK, &pt, PaddingClaim::honest(5)));
}

#[test]
fn negative_or_oversized_length_is_rejected() {
    let mut pt = encode_plaintext(b"", Bucket::OneK).expect("fits");
    for (header, unused) in [(Val::NEG_ONE, 1), (Val::from_u32(Val::ORDER_U32 - 2), 2)] {
        pt[0] = header;
        let claim = PaddingClaim {
            used: 1,
            unused_bytes: unused,
        };
        assert!(malformed(Bucket::OneK, &pt, claim));
    }
    let mut pt = encode_plaintext(b"", Bucket::OneK).expect("fits");
    pt[0] = Val::from_usize(Bucket::OneK.capacity_bytes() + 3);
    assert!(malformed(Bucket::OneK, &pt, PaddingClaim::honest(0)));
}
