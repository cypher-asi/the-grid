//! Trace generation for [`ShapeAir`].

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::GenericPoseidon2LinearLayersKoalaBear;
use p3_matrix::dense::RowMajorMatrix;
use p3_poseidon2_air::generate_trace_rows;

use crate::StarkError;
use crate::air::{
    HALF_FULL, PARTIAL, PERM_COLS, PermConstants, SBOX_DEGREE, SBOX_REGISTERS, ShapeAir, col,
    perm_constants,
};
use crate::cipher::{
    Key, Nonce, Sealed, SectorIds, State, encode_plaintext, encryption_inputs, hash_inputs,
};
use crate::params::*;
use crate::schema;

const EXTRA_COLS: usize = col::NUM_COLS - col::PT;

/// A proof instance: the public blob, the public values and the private trace.
pub struct Instance {
    pub sealed: Sealed,
    pub public_values: Vec<Val>,
    pub trace: RowMajorMatrix<Val>,
}

/// What the prover claims about the padding of a plaintext.
#[derive(Clone, Copy, Debug)]
pub struct PaddingClaim {
    /// Elements in use, header included.
    pub used: usize,
    /// Unused bytes in the last element in use (0, 1 or 2).
    pub unused_bytes: usize,
}

impl PaddingClaim {
    /// The honest claim for content of `len` bytes.
    pub const fn honest(len: usize) -> Self {
        let content_elems = len.div_ceil(BYTES_PER_ELEM);
        Self {
            used: 1 + content_elems,
            unused_bytes: content_elems * BYTES_PER_ELEM - len,
        }
    }
}

/// Encrypt `content` and build the trace proving it.
pub fn build_trace(
    air: &ShapeAir,
    ids: &SectorIds,
    key: &Key,
    nonce: &Nonce,
    content: &[u8],
) -> Result<Instance, StarkError> {
    let pt = encode_plaintext(content, air.bucket())?;
    build_trace_with_claim(
        air,
        ids,
        key,
        nonce,
        &pt,
        PaddingClaim::honest(content.len()),
    )
}

/// Build a trace from raw plaintext elements and a padding claim.
///
/// Used directly only to construct malformed witnesses in tests: nothing
/// here checks that the claim is true, the AIR does.
#[doc(hidden)]
pub fn build_trace_with_claim(
    air: &ShapeAir,
    ids: &SectorIds,
    key: &Key,
    nonce: &Nonce,
    pt: &[Val],
    claim: PaddingClaim,
) -> Result<Instance, StarkError> {
    let bucket = air.bucket();
    if pt.len() != bucket.plaintext_elems() || claim.used == 0 || claim.used > pt.len() {
        return Err(StarkError::Config(
            "plaintext or claim does not fit the bucket".into(),
        ));
    }
    let enc = encryption_inputs(key, nonce, ids, pt);
    let sealed = Sealed {
        nonce: *nonce,
        ciphertext: enc.ciphertext,
        tag: enc.tag,
    };
    let (hash_in, digest) = hash_inputs(&sealed, ids);
    let constants = perm_constants()?;
    let e = perm_trace(enc.inputs, air.height(), &constants);
    let h = perm_trace(hash_in, air.height(), &constants);
    let extra = padding_columns(pt, claim, air);
    let trace = assemble(&e, &h, &extra, air.height());
    Ok(Instance {
        public_values: ids.public_values(&digest),
        sealed,
        trace,
    })
}

fn perm_trace(
    mut inputs: Vec<State>,
    height: usize,
    constants: &PermConstants,
) -> RowMajorMatrix<Val> {
    inputs.resize(height, [Val::ZERO; WIDTH]);
    generate_trace_rows::<
        Val,
        GenericPoseidon2LinearLayersKoalaBear,
        WIDTH,
        SBOX_DEGREE,
        SBOX_REGISTERS,
        HALF_FULL,
        PARTIAL,
    >(inputs, constants, 0)
}

fn padding_columns(pt: &[Val], claim: PaddingClaim, air: &ShapeAir) -> Vec<Val> {
    let (bucket, height) = (air.bucket(), air.height());
    let mut out = vec![Val::ZERO; height * EXTRA_COLS];
    let tail_index = claim.used - 1;
    for block in 0..bucket.blocks() {
        let row_start = (HEADER_ROWS + block) * EXTRA_COLS;
        let row = &mut out[row_start..row_start + EXTRA_COLS];
        let first = block * RATE;
        for j in 0..RATE {
            row[j] = pt[first + j];
            row[RATE + j] = Val::from_bool(first + j < claim.used);
        }
        row[col::ACC - col::PT] = Val::from_usize(claim.used.min(first + RATE));
        row[col::LEN - col::PT] = pt[0];
        row[col::S1 - col::PT] = Val::from_bool(claim.unused_bytes == 1);
        row[col::S2 - col::PT] = Val::from_bool(claim.unused_bytes == 2);
        if (first..first + RATE).contains(&tail_index) {
            fill_tail(row, pt[tail_index]);
        }
        schema::fill_row(row, air.schema(), pt, block);
    }
    out
}

/// The tail and its low 24 bits. A tail of 24 bits or more cannot be
/// decomposed; the bits then disagree with the tail and the AIR rejects it.
fn fill_tail(row: &mut [Val], tail: Val) {
    row[col::TAIL - col::PT] = tail;
    let value = tail.as_canonical_u32();
    for i in 0..col::NUM_BITS {
        row[col::BITS - col::PT + i] = Val::from_bool((value >> i) & 1 == 1);
    }
}

fn assemble(
    e: &RowMajorMatrix<Val>,
    h: &RowMajorMatrix<Val>,
    extra: &[Val],
    height: usize,
) -> RowMajorMatrix<Val> {
    let mut values = Vec::with_capacity(height * col::NUM_COLS);
    for r in 0..height {
        values.extend_from_slice(&e.values[r * PERM_COLS..(r + 1) * PERM_COLS]);
        values.extend_from_slice(&h.values[r * PERM_COLS..(r + 1) * PERM_COLS]);
        values.extend_from_slice(&extra[r * EXTRA_COLS..(r + 1) * EXTRA_COLS]);
    }
    RowMajorMatrix::new(values, col::NUM_COLS)
}
