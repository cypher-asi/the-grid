//! The Zephyr spend proof (PQ Phase 5, p5-zephyr-spend).
//!
//! Statement, for public `(C_in, N, C_0, C_1)` and an outputs binding `b`:
//! there exist a spend secret `s`, an input note `(v_in, r_in)` and output
//! notes `(v_i, pk_i, r_i)` such that
//!
//! - `pk = H_PK(s)`
//! - `C_in = H_NOTE([v_in, r_in], pk)`
//! - `N = H_NULL(s, C_in)`
//! - `C_i = H_NOTE([v_i, r_i], pk_i)` for both outputs
//! - every value is a u64 (four 16-bit limbs, bit-decomposed) and
//!   `v_in = v_0 + v_1` exactly (limb-wise with boolean carries).
//!
//! `H_D` is a Poseidon2-24 sponge (rate 12, capacity 12) whose capacity
//! starts as `[D, VERSION, 0..]`; digests are the 12-element rate, 48
//! bytes. `b` (a hash of the outputs' encrypted data) is absorbed into the
//! transcript, so a proof cannot be moved to other note data. The proof
//! uses the same zero-knowledge configuration as the shape proofs.
//!
//! Trace: one permutation per row.
//!
//! | row | sponge | absorbed block |
//! | --- | --- | --- |
//! | 0 | PK, fresh | `s` |
//! | 1 | NOTE, fresh | `v_in limbs, r_in` |
//! | 2 | chained | `pk` (carried from row 0); output `C_in` |
//! | 3 | NULL, fresh | `s` (carried from row 0) |
//! | 4 | chained | `C_in` (carried from row 2); output `N` |
//! | 5, 6 | NOTE | `v_0, r_0`, then `pk_0`; output `C_0` |
//! | 7, 8 | NOTE | `v_1, r_1`, then `pk_1`; output `C_1`; balance on row 7 |

use std::borrow::Cow;
use std::panic::{AssertUnwindSafe, catch_unwind};

use grid_core::MAX_SHAPE_PROOF_BYTES;
use hkdf::Hkdf;
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::GenericPoseidon2LinearLayersKoalaBear;
use p3_matrix::dense::RowMajorMatrix;
use p3_poseidon2_air::generate_trace_rows;
use p3_symmetric::Permutation;
use p3_uni_stark::{SubAirBuilder, prove, verify};
use rand::RngExt;
use sha2::Sha512;
use zeroize::Zeroize;

use crate::StarkError;
use crate::air::{
    HALF_FULL, PARTIAL, PERM_COLS, PermAir, SBOX_DEGREE, SBOX_REGISTERS, perm_constants, perm_out,
};
use crate::cipher::{State, elements_to_bytes, permutation};
use crate::config::{
    FriSettings, StarkProof, decode_proof, encode_proof, log_height_for, stark_config_with,
};
use crate::entropy::os_rng;
use crate::params::{RATE, Val, WIDTH};

/// Digest length in field elements (commitments, nullifiers, keys).
pub const DIGEST_ELEMS: usize = 12;
/// Digest length in bytes.
pub const DIGEST_BYTES: usize = 4 * DIGEST_ELEMS;
/// Blinding length in field elements.
pub const BLINDING_ELEMS: usize = 8;
/// Value limbs (16 bits each).
const LIMBS: usize = 4;
const LIMB_BITS: usize = 16;
/// Rows the statement uses.
const USED_ROWS: usize = 9;
/// Largest accepted spend proof.
pub const MAX_SPEND_PROOF_BYTES: usize = MAX_SHAPE_PROOF_BYTES;

const DOMAIN_PK: u32 = 0x00_504b59; // "PKY"
const DOMAIN_NOTE: u32 = 0x00_4e4f54; // "NOT"
const DOMAIN_NULL: u32 = 0x00_4e554c; // "NUL"
const VERSION: u32 = 1;
const KEY_INFO: &[u8] = b"grid/zephyr/spend-key/v1";

/// A 48-byte digest: a commitment, nullifier or owner public key.
pub type Digest = [u8; DIGEST_BYTES];

/// Column layout.
mod col {
    use super::{DIGEST_ELEMS, LIMB_BITS, LIMBS, PERM_COLS};
    /// The absorbed block of the row.
    pub const BLK: usize = PERM_COLS;
    /// `pk`, carried from row 0 to row 2.
    pub const K1: usize = BLK + DIGEST_ELEMS;
    /// The secret, carried from row 0 to row 3.
    pub const K2: usize = K1 + DIGEST_ELEMS;
    /// `C_in`, carried from row 2 to row 4.
    pub const K3: usize = K2 + DIGEST_ELEMS;
    /// `v_in` limbs, carried from row 1 to row 7.
    pub const VIN: usize = K3 + DIGEST_ELEMS;
    /// `v_0` limbs, carried from row 5 to row 7.
    pub const V0: usize = VIN + LIMBS;
    /// Bits of the four value limbs of the row.
    pub const BITS: usize = V0 + LIMBS;
    /// Carries of the balance equation.
    pub const CY: usize = BITS + LIMBS * LIMB_BITS;
    /// Trace width.
    pub const NUM_COLS: usize = CY + LIMBS - 1;
}

/// Row selectors.
mod sel {
    pub const FRESH_PK: usize = 0;
    pub const FRESH_NOTE: usize = 1;
    pub const FRESH_NULL: usize = 2;
    /// Local row is followed by a chained row.
    pub const CHAIN: usize = 3;
    pub const T0: usize = 4;
    pub const T1: usize = 5;
    pub const T2: usize = 6;
    pub const T3: usize = 7;
    /// Copy `VIN` to the next row.
    pub const VCOPY: usize = 8;
    pub const T5: usize = 9;
    pub const T6: usize = 10;
    pub const VAL: usize = 11;
    pub const BAL: usize = 12;
    /// Output rows of `C_in`, `N`, `C_0`, `C_1`.
    pub const PUB: usize = 13;
    pub const COUNT: usize = 17;
}

/// A spend secret, as field elements. Owner of every note whose key is
/// [`SpendKey::public_key`].
#[derive(Clone, PartialEq, Eq)]
pub struct SpendKey([Val; DIGEST_ELEMS]);

impl core::fmt::Debug for SpendKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SpendKey([REDACTED])")
    }
}

impl SpendKey {
    /// Expand 32 secret bytes with HKDF-SHA-512 into 12 field elements.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, StarkError> {
        let hkdf = Hkdf::<Sha512>::new(None, bytes);
        let mut okm = [0u8; 8 * DIGEST_ELEMS];
        hkdf.expand(KEY_INFO, &mut okm)
            .map_err(|e| StarkError::Config(format!("key expansion: {e}")))?;
        let mut elems = [Val::ZERO; DIGEST_ELEMS];
        for (slot, chunk) in elems.iter_mut().zip(okm.as_chunks::<8>().0) {
            *slot = Val::from_u64(u64::from_le_bytes(*chunk));
        }
        okm.zeroize();
        Ok(Self(elems))
    }

    /// The owner public key `H_PK(s)`.
    pub fn public_key(&self) -> Digest {
        to_digest(&sponge(DOMAIN_PK, &[&self.0]))
    }
}

/// A note: value, owner public key and blinding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Note {
    pub value: u64,
    pub owner: Digest,
    blinding: [Val; BLINDING_ELEMS],
}

impl Note {
    /// A note with fresh OS-random blinding.
    pub fn new(value: u64, owner: Digest) -> Result<Self, StarkError> {
        let mut rng = os_rng()?;
        Ok(Self {
            value,
            owner,
            blinding: core::array::from_fn(|_| rng.random()),
        })
    }

    /// The blinding as bytes (to hand to the note's recipient).
    pub fn blinding_bytes(&self) -> Vec<u8> {
        elements_to_bytes(&self.blinding)
    }

    /// Rebuild a note from its parts, rejecting non-canonical encodings.
    pub fn from_parts(value: u64, owner: Digest, blinding: &[u8]) -> Result<Self, StarkError> {
        let elems = parse_elems(blinding)?;
        let blinding = <[Val; BLINDING_ELEMS]>::try_from(elems)
            .map_err(|_| StarkError::Encoding("blinding length".into()))?;
        Ok(Self {
            value,
            owner,
            blinding,
        })
    }

    /// The note commitment `H_NOTE([v, r], pk)`.
    pub fn commitment(&self) -> Result<Digest, StarkError> {
        let owner = digest_elems(&self.owner)?;
        Ok(to_digest(&sponge(
            DOMAIN_NOTE,
            &[&self.value_block(), &owner],
        )))
    }

    fn value_block(&self) -> [Val; RATE] {
        let mut block = [Val::ZERO; RATE];
        for (k, limb) in block.iter_mut().take(LIMBS).enumerate() {
            *limb = Val::from_u64((self.value >> (LIMB_BITS * k)) & 0xFFFF);
        }
        block[LIMBS..].copy_from_slice(&self.blinding);
        block
    }
}

/// The nullifier `H_NULL(s, C)` of the note committed to by `commitment`.
pub fn nullifier(key: &SpendKey, commitment: &Digest) -> Result<Digest, StarkError> {
    let c = digest_elems(commitment)?;
    Ok(to_digest(&sponge(DOMAIN_NULL, &[&key.0, &c])))
}

/// The public side of a spend.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpendStatement {
    pub input_commitment: Digest,
    pub nullifier: Digest,
    pub outputs: [Digest; 2],
    /// Hash of the outputs' note data, bound into the transcript.
    pub outputs_binding: [u8; 32],
}

/// Prove spending `input` (owned by `key`) into `outputs`.
pub fn prove_spend(
    key: &SpendKey,
    input: &Note,
    outputs: &[Note; 2],
    outputs_binding: [u8; 32],
) -> Result<(SpendStatement, Vec<u8>), StarkError> {
    if input.owner != key.public_key() {
        return Err(StarkError::Proving(
            "input note is not owned by the key".into(),
        ));
    }
    let total = outputs[0].value.checked_add(outputs[1].value);
    if total != Some(input.value) {
        return Err(StarkError::Proving(
            "outputs do not balance the input".into(),
        ));
    }
    let (trace, statement) = build_trace(key, input, outputs, outputs_binding)?;
    let air = SpendAir::new()?;
    let config = stark_config_with(&FriSettings::PRODUCTION, separator(&outputs_binding))?;
    let public = public_values(&statement)?;
    let proof = match catch_unwind(AssertUnwindSafe(|| prove(&config, &air, trace, &public))) {
        Ok(Ok(proof)) => proof,
        Ok(Err(e)) => return Err(StarkError::Proving(format!("{e:?}"))),
        Err(_) => return Err(StarkError::Proving("prover panicked".into())),
    };
    Ok((statement, encode_proof(&proof)?))
}

/// The spend verifier, with its AIR built once.
pub struct SpendVerifier {
    air: SpendAir,
}

impl SpendVerifier {
    pub fn new() -> Result<Self, StarkError> {
        Ok(Self {
            air: SpendAir::new()?,
        })
    }

    /// Verify `proof` for `statement`. Never panics: an upstream panic is
    /// a rejection.
    pub fn verify(&self, statement: &SpendStatement, proof: &[u8]) -> Result<(), StarkError> {
        if proof.len() > MAX_SPEND_PROOF_BYTES {
            return Err(StarkError::Encoding(format!(
                "spend proof of {} bytes exceeds {MAX_SPEND_PROOF_BYTES}",
                proof.len()
            )));
        }
        let public = public_values(statement)?;
        let proof: StarkProof = decode_proof(proof)?;
        if proof.degree_bits != self.air.log_height + 1 {
            return Err(StarkError::Verification("wrong trace height".into()));
        }
        let config = stark_config_with(
            &FriSettings::PRODUCTION,
            separator(&statement.outputs_binding),
        )?;
        match catch_unwind(AssertUnwindSafe(|| {
            verify(&config, &self.air, &proof, &public)
        })) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(StarkError::Verification(format!("{e:?}"))),
            Err(_) => Err(StarkError::VerifierPanicked),
        }
    }
}

fn separator(outputs_binding: &[u8; 32]) -> Vec<u8> {
    let fri = FriSettings::PRODUCTION;
    let mut out = b"GRID/stark-spend/v1".to_vec();
    for f in [
        fri.log_blowup,
        fri.num_queries,
        fri.query_pow_bits,
        fri.batch_pow_bits,
    ] {
        out.extend_from_slice(&(f as u64).to_le_bytes());
    }
    out.extend_from_slice(outputs_binding);
    out
}

fn public_values(statement: &SpendStatement) -> Result<Vec<Val>, StarkError> {
    let mut out = Vec::with_capacity(4 * DIGEST_ELEMS);
    for d in [
        &statement.input_commitment,
        &statement.nullifier,
        &statement.outputs[0],
        &statement.outputs[1],
    ] {
        out.extend_from_slice(&digest_elems(d)?);
    }
    Ok(out)
}

fn parse_elems(bytes: &[u8]) -> Result<Vec<Val>, StarkError> {
    let (chunks, rest) = bytes.as_chunks::<4>();
    if !rest.is_empty() {
        return Err(StarkError::Encoding("length is not a multiple of 4".into()));
    }
    chunks
        .iter()
        .enumerate()
        .map(|(index, c)| {
            let v = u32::from_le_bytes(*c);
            (v < Val::ORDER_U32)
                .then(|| Val::from_u32(v))
                .ok_or(StarkError::NonCanonical { index })
        })
        .collect()
}

fn digest_elems(d: &Digest) -> Result<[Val; DIGEST_ELEMS], StarkError> {
    let elems = parse_elems(d)?;
    <[Val; DIGEST_ELEMS]>::try_from(elems).map_err(|_| StarkError::Encoding("digest".into()))
}

fn to_digest(elems: &[Val; DIGEST_ELEMS]) -> Digest {
    let mut out = [0u8; DIGEST_BYTES];
    out.copy_from_slice(&elements_to_bytes(elems));
    out
}

fn iv(domain: u32) -> State {
    let mut s = [Val::ZERO; WIDTH];
    s[RATE] = Val::from_u32(domain);
    s[RATE + 1] = Val::from_u32(VERSION);
    s
}

/// Permutation inputs of a sponge over `blocks`, and its digest.
fn sponge_inputs(domain: u32, blocks: &[&[Val; RATE]]) -> (Vec<State>, [Val; DIGEST_ELEMS]) {
    let perm = permutation();
    let mut state = iv(domain);
    let mut inputs = Vec::with_capacity(blocks.len());
    for block in blocks {
        for (s, b) in state.iter_mut().zip(block.iter()) {
            *s += *b;
        }
        inputs.push(state);
        perm.permute_mut(&mut state);
    }
    let mut digest = [Val::ZERO; DIGEST_ELEMS];
    digest.copy_from_slice(&state[..DIGEST_ELEMS]);
    (inputs, digest)
}

fn sponge(domain: u32, blocks: &[&[Val; RATE]]) -> [Val; DIGEST_ELEMS] {
    sponge_inputs(domain, blocks).1
}

/// The spend AIR. Everything about it is fixed: nothing is read from a
/// proof.
pub struct SpendAir {
    perm: PermAir,
    log_height: usize,
    selectors: Vec<Vec<Val>>,
}

impl SpendAir {
    pub fn new() -> Result<Self, StarkError> {
        let log_height = log_height_for(USED_ROWS, &FriSettings::PRODUCTION);
        let height = 1 << log_height;
        let rows: [&[usize]; sel::COUNT] = [
            &[0],
            &[1, 5, 7],
            &[3],
            &[1, 3, 5, 7],
            &[0],
            &[1],
            &[2],
            &[3],
            &[2, 3, 4, 5, 6],
            &[5],
            &[6],
            &[1, 5, 7],
            &[7],
            &[2],
            &[4],
            &[6],
            &[8],
        ];
        let selectors = rows
            .iter()
            .map(|on| {
                (0..height)
                    .map(|r| Val::from_bool(on.contains(&r)))
                    .collect()
            })
            .collect();
        Ok(Self {
            perm: PermAir::new(perm_constants()?),
            log_height,
            selectors,
        })
    }
}

impl BaseAir<Val> for SpendAir {
    fn width(&self) -> usize {
        col::NUM_COLS
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        let mut cols: Vec<usize> = (0..WIDTH).collect();
        cols.extend(col::BLK..col::BITS);
        cols
    }

    fn num_periodic_columns(&self) -> usize {
        sel::COUNT
    }

    fn periodic_columns(&self) -> Cow<'_, [Vec<Val>]> {
        Cow::Borrowed(&self.selectors)
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }

    fn num_public_values(&self) -> usize {
        4 * DIGEST_ELEMS
    }
}

impl<AB: AirBuilder<F = Val>> Air<AB> for SpendAir {
    fn eval(&self, builder: &mut AB) {
        let mut sub = SubAirBuilder::<AB, PermAir, AB::Var>::new(builder, 0..PERM_COLS);
        self.perm.eval(&mut sub);
        let main = builder.main();
        let local: Vec<AB::Var> = main.current_slice().to_vec();
        let next: Vec<AB::Var> = main.next_slice().to_vec();
        let s: Vec<AB::Expr> = builder
            .periodic_values()
            .iter()
            .map(|v| (*v).into())
            .collect();
        let pubs: Vec<AB::Expr> = builder
            .public_values()
            .iter()
            .map(|v| (*v).into())
            .collect();
        eval_sponges(builder, &s, &local, &next);
        eval_carries(builder, &s, &local, &next);
        eval_values(builder, &s, &local);
        let out = perm_out(0);
        for (i, start) in (0..4).map(|i| (i, i * DIGEST_ELEMS)) {
            let mut b = builder.when(s[sel::PUB + i].clone());
            for j in 0..DIGEST_ELEMS {
                b.assert_eq(local[out + j], pubs[start + j].clone());
            }
        }
    }
}

fn eval_sponges<AB: AirBuilder<F = Val>>(
    builder: &mut AB,
    s: &[AB::Expr],
    local: &[AB::Var],
    next: &[AB::Var],
) {
    for (selector, domain) in [
        (sel::FRESH_PK, DOMAIN_PK),
        (sel::FRESH_NOTE, DOMAIN_NOTE),
        (sel::FRESH_NULL, DOMAIN_NULL),
    ] {
        let iv = iv(domain);
        let mut b = builder.when(s[selector].clone());
        for j in 0..WIDTH {
            let expected = if j < RATE {
                local[col::BLK + j].into()
            } else {
                AB::Expr::from(iv[j])
            };
            b.assert_eq(local[j], expected);
        }
    }
    let out = perm_out(0);
    let mut b = builder.when(s[sel::CHAIN].clone());
    for j in 0..WIDTH {
        let absorbed: AB::Expr = if j < RATE {
            next[col::BLK + j].into()
        } else {
            AB::Expr::ZERO
        };
        b.assert_eq(next[j], local[out + j] + absorbed);
    }
}

fn copy<AB: AirBuilder<F = Val>>(
    builder: &mut AB,
    s: AB::Expr,
    to: &[AB::Var],
    from: &[AB::Var],
    len: usize,
) {
    let mut b = builder.when(s);
    for j in 0..len {
        b.assert_eq(to[j], from[j]);
    }
}

fn eval_carries<AB: AirBuilder<F = Val>>(
    builder: &mut AB,
    s: &[AB::Expr],
    local: &[AB::Var],
    next: &[AB::Var],
) {
    let out = perm_out(0);
    let d = DIGEST_ELEMS;
    copy(
        builder,
        s[sel::T0].clone(),
        &next[col::K1..],
        &local[out..],
        d,
    );
    copy(
        builder,
        s[sel::T0].clone(),
        &next[col::K2..],
        &local[col::BLK..],
        d,
    );
    copy(
        builder,
        s[sel::T1].clone(),
        &next[col::BLK..],
        &local[col::K1..],
        d,
    );
    copy(
        builder,
        s[sel::T1].clone(),
        &next[col::K2..],
        &local[col::K2..],
        d,
    );
    copy(
        builder,
        s[sel::T1].clone(),
        &next[col::VIN..],
        &local[col::BLK..],
        LIMBS,
    );
    copy(
        builder,
        s[sel::T2].clone(),
        &next[col::BLK..],
        &local[col::K2..],
        d,
    );
    copy(
        builder,
        s[sel::T2].clone(),
        &next[col::K3..],
        &local[out..],
        d,
    );
    copy(
        builder,
        s[sel::T3].clone(),
        &next[col::BLK..],
        &local[col::K3..],
        d,
    );
    copy(
        builder,
        s[sel::VCOPY].clone(),
        &next[col::VIN..],
        &local[col::VIN..],
        LIMBS,
    );
    copy(
        builder,
        s[sel::T5].clone(),
        &next[col::V0..],
        &local[col::BLK..],
        LIMBS,
    );
    copy(
        builder,
        s[sel::T6].clone(),
        &next[col::V0..],
        &local[col::V0..],
        LIMBS,
    );
}

/// Value limbs are 16 bits; on row 7, `v_in = v_0 + v_1` limb-wise.
fn eval_values<AB: AirBuilder<F = Val>>(builder: &mut AB, s: &[AB::Expr], local: &[AB::Var]) {
    let mut b = builder.when(s[sel::VAL].clone());
    for k in 0..LIMBS {
        let bits = col::BITS + LIMB_BITS * k;
        let sum: AB::Expr = (0..LIMB_BITS)
            .map(|i| local[bits + i] * AB::Expr::from_u32(1 << i))
            .sum();
        b.assert_eq(local[col::BLK + k], sum);
        for i in 0..LIMB_BITS {
            b.assert_bool(local[bits + i]);
        }
    }
    let mut b = builder.when(s[sel::BAL].clone());
    let base = AB::Expr::from_u32(1 << LIMB_BITS);
    for k in 0..LIMBS {
        let carry_in: AB::Expr = if k == 0 {
            AB::Expr::ZERO
        } else {
            local[col::CY + k - 1].into()
        };
        let carry_out: AB::Expr = if k + 1 == LIMBS {
            AB::Expr::ZERO
        } else {
            local[col::CY + k].into()
        };
        if k + 1 < LIMBS {
            b.assert_bool(local[col::CY + k]);
        }
        b.assert_eq(
            local[col::V0 + k] + local[col::BLK + k] + carry_in,
            local[col::VIN + k] + carry_out * base.clone(),
        );
    }
}

/// The witness trace and the statement it proves.
fn build_trace(
    key: &SpendKey,
    input: &Note,
    outputs: &[Note; 2],
    outputs_binding: [u8; 32],
) -> Result<(RowMajorMatrix<Val>, SpendStatement), StarkError> {
    let pk = sponge(DOMAIN_PK, &[&key.0]);
    let in_block = input.value_block();
    let (note_in, c_in) = sponge_inputs(DOMAIN_NOTE, &[&in_block, &pk]);
    let (null_in, n) = sponge_inputs(DOMAIN_NULL, &[&key.0, &c_in]);
    let mut blocks: Vec<[Val; RATE]> = vec![key.0, in_block, pk, key.0, c_in];
    let mut inputs: Vec<State> = sponge_inputs(DOMAIN_PK, &[&key.0]).0;
    inputs.extend(note_in);
    inputs.extend(null_in);
    let mut commitments = [[0u8; DIGEST_BYTES]; 2];
    for (note, slot) in outputs.iter().zip(&mut commitments) {
        let owner = digest_elems(&note.owner)?;
        let block = note.value_block();
        let (rows, c) = sponge_inputs(DOMAIN_NOTE, &[&block, &owner]);
        inputs.extend(rows);
        blocks.extend([block, owner]);
        *slot = to_digest(&c);
    }
    let height = 1usize << log_height_for(USED_ROWS, &FriSettings::PRODUCTION);
    let constants = perm_constants()?;
    let mut perm_inputs = inputs;
    perm_inputs.resize(height, [Val::ZERO; WIDTH]);
    let perm = generate_trace_rows::<
        Val,
        GenericPoseidon2LinearLayersKoalaBear,
        WIDTH,
        SBOX_DEGREE,
        SBOX_REGISTERS,
        HALF_FULL,
        PARTIAL,
    >(perm_inputs, &constants, 0);
    let extra = col::NUM_COLS - PERM_COLS;
    let mut values = Vec::with_capacity(height * col::NUM_COLS);
    let values_of = |note: &Note| note.value_block()[..LIMBS].to_vec();
    for r in 0..height {
        values.extend_from_slice(&perm.values[r * PERM_COLS..(r + 1) * PERM_COLS]);
        let mut row = vec![Val::ZERO; extra];
        let at = |c: usize| c - PERM_COLS;
        if let Some(block) = blocks.get(r) {
            row[at(col::BLK)..at(col::BLK) + RATE].copy_from_slice(block);
        }
        if (1..=2).contains(&r) {
            row[at(col::K1)..at(col::K1) + DIGEST_ELEMS].copy_from_slice(&pk);
        }
        if (1..=3).contains(&r) {
            row[at(col::K2)..at(col::K2) + DIGEST_ELEMS].copy_from_slice(&key.0);
        }
        if (3..=4).contains(&r) {
            row[at(col::K3)..at(col::K3) + DIGEST_ELEMS].copy_from_slice(&c_in);
        }
        if (2..=7).contains(&r) {
            row[at(col::VIN)..at(col::VIN) + LIMBS].copy_from_slice(&values_of(input));
        }
        if (6..=7).contains(&r) {
            row[at(col::V0)..at(col::V0) + LIMBS].copy_from_slice(&values_of(&outputs[0]));
        }
        if [1, 5, 7].contains(&r) {
            fill_bits(&mut row, &blocks[r][..LIMBS]);
        }
        if r == 7 {
            fill_carries(&mut row, outputs[0].value, outputs[1].value);
        }
        values.extend(row);
    }
    let statement = SpendStatement {
        input_commitment: to_digest(&c_in),
        nullifier: to_digest(&n),
        outputs: commitments,
        outputs_binding,
    };
    Ok((RowMajorMatrix::new(values, col::NUM_COLS), statement))
}

fn fill_bits(row: &mut [Val], limbs: &[Val]) {
    for (k, limb) in limbs.iter().enumerate() {
        let v = limb.as_canonical_u32();
        for i in 0..LIMB_BITS {
            row[col::BITS - PERM_COLS + LIMB_BITS * k + i] = Val::from_bool((v >> i) & 1 == 1);
        }
    }
}

fn fill_carries(row: &mut [Val], a: u64, b: u64) {
    let mut carry = 0u64;
    for k in 0..LIMBS - 1 {
        let shift = LIMB_BITS * k;
        let sum = ((a >> shift) & 0xFFFF) + ((b >> shift) & 0xFFFF) + carry;
        carry = sum >> LIMB_BITS;
        row[col::CY - PERM_COLS + k] = Val::from_u64(carry);
    }
}

#[cfg(test)]
#[path = "spend_tests.rs"]
mod tests;
