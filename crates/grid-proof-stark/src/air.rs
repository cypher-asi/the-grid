//! The shape AIR.
//!
//! Each row carries two Poseidon2-24 permutations, `E` (the cipher duplex)
//! and `H` (the ciphertext hash sponge), plus padding bookkeeping. Rows:
//!
//! | row | E input | H input |
//! | --- | --- | --- |
//! | 0 (init) | `[key, nonce, ENC, n, V, 0]` | `[nonce, 0, HSH, n, V, 0..]` |
//! | 1 | `E_out[0] + program` | `H_out[0] + program` |
//! | 2 | `E_out[1] + sector` | `H_out[1] + sector` |
//! | 3+i (data) | `E_out[r-1] + pt_i` (rate = `ct_i`) | `H_out[r-1] + ct_i` |
//! | n+3 (final) | free | `H_out[r-1] + tag`, `H_out.rate = digest` |
//! | rest | free | free |
//!
//! Row kinds are marked by periodic columns (period = trace height), which
//! the verifier evaluates itself: nothing is committed at setup. Every
//! constraint has degree at most 3.

use std::borrow::Cow;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::{
    GenericPoseidon2LinearLayersKoalaBear, KOALABEAR_POSEIDON2_HALF_FULL_ROUNDS,
    KOALABEAR_POSEIDON2_PARTIAL_ROUNDS_24, KOALABEAR_POSEIDON2_RC_24_EXTERNAL_FINAL,
    KOALABEAR_POSEIDON2_RC_24_EXTERNAL_INITIAL, KOALABEAR_POSEIDON2_RC_24_INTERNAL,
    KOALABEAR_S_BOX_DEGREE,
};
use p3_poseidon2::ExternalLayerConstants;
use p3_poseidon2_air::{Poseidon2Air, RoundConstants, num_cols};
use p3_uni_stark::SubAirBuilder;

use grid_core::FixedLayout;

use crate::StarkError;
use crate::params::*;
use crate::schema::{self, Schema, schema_selectors};

pub(crate) const SBOX_DEGREE: u64 = KOALABEAR_S_BOX_DEGREE;
pub(crate) const SBOX_REGISTERS: usize = 0;
pub(crate) const HALF_FULL: usize = KOALABEAR_POSEIDON2_HALF_FULL_ROUNDS;
pub(crate) const PARTIAL: usize = KOALABEAR_POSEIDON2_PARTIAL_ROUNDS_24;

/// Poseidon2-24 AIR over the published KoalaBear constants.
pub type PermAir = Poseidon2Air<
    Val,
    GenericPoseidon2LinearLayersKoalaBear,
    WIDTH,
    SBOX_DEGREE,
    SBOX_REGISTERS,
    HALF_FULL,
    PARTIAL,
>;

/// Round constants in the AIR's layout.
pub type PermConstants = RoundConstants<Val, WIDTH, HALF_FULL, PARTIAL>;

/// Columns of one permutation (inputs first, outputs last).
pub const PERM_COLS: usize = num_cols::<WIDTH, SBOX_DEGREE, SBOX_REGISTERS, HALF_FULL, PARTIAL>();

/// Column layout.
pub mod col {
    use super::{PERM_COLS, RATE};

    /// First column of the cipher permutation.
    pub const E: usize = 0;
    /// First column of the hash permutation.
    pub const H: usize = PERM_COLS;
    /// Plaintext block (12).
    pub const PT: usize = 2 * PERM_COLS;
    /// "Element in use" mask (12).
    pub const MASK: usize = PT + RATE;
    /// Running count of mask ones.
    pub const ACC: usize = MASK + RATE;
    /// Content length in bytes (copied from the header).
    pub const LEN: usize = ACC + 1;
    /// One unused byte in the boundary element.
    pub const S1: usize = LEN + 1;
    /// Two unused bytes in the boundary element.
    pub const S2: usize = S1 + 1;
    /// The boundary element (last element in use), zero on other rows.
    pub const TAIL: usize = S2 + 1;
    /// 24-bit decomposition of `TAIL`.
    pub const BITS: usize = TAIL + 1;
    /// Number of bits in `BITS`.
    pub const NUM_BITS: usize = 24;
    /// Range bits of every plaintext slot: `RBITS + 24 * slot + bit`.
    pub const RBITS: usize = BITS + NUM_BITS;
    /// Byte-zero flags of every slot: `ZF + 3 * slot + byte`.
    pub const ZF: usize = RBITS + RATE * NUM_BITS;
    /// Running count of allowed bytes in a variable field.
    pub const FACC: usize = ZF + 3 * RATE;
    /// Length element of the current variable field.
    pub const FLEN: usize = FACC + 1;
    /// Trace width.
    pub const NUM_COLS: usize = FLEN + 1;
}

/// Output column of the permutation starting at `base`.
pub const fn perm_out(base: usize) -> usize {
    base + PERM_COLS - WIDTH
}

/// Periodic selector indices.
pub mod sel {
    /// Row 0: IV checks; transition absorbing the program id.
    pub const INIT: usize = 0;
    /// Row 1: transition absorbing the sector id.
    pub const AAD1: usize = 1;
    /// Rows 2..=n+1: transition into a data row.
    pub const INTO_DATA: usize = 2;
    /// Rows 3..=n+2: data rows.
    pub const DATA: usize = 3;
    /// Row 3: first data row.
    pub const FIRST_DATA: usize = 4;
    /// Rows 3..=n+1: transition from a data row to a data row.
    pub const DATA_DATA: usize = 5;
    /// Row n+2: last data row; transition absorbing the tag.
    pub const LAST_DATA: usize = 6;
    /// Row n+3: digest output.
    pub const FINAL: usize = 7;
    /// Number of selectors.
    pub const COUNT: usize = 8;
}

/// The shape statement for one bucket and trace height, optionally with a
/// fixed record layout the plaintext must conform to.
pub struct ShapeAir {
    bucket: Bucket,
    log_height: usize,
    perm: PermAir,
    selectors: Vec<Vec<Val>>,
    schema: Option<Schema>,
}

/// The published Poseidon2-24 constants in the AIR's layout.
pub fn perm_constants() -> Result<PermConstants, StarkError> {
    let external = ExternalLayerConstants::new(
        KOALABEAR_POSEIDON2_RC_24_EXTERNAL_INITIAL.to_vec(),
        KOALABEAR_POSEIDON2_RC_24_EXTERNAL_FINAL.to_vec(),
    );
    RoundConstants::try_from_layers(&external, &KOALABEAR_POSEIDON2_RC_24_INTERNAL)
        .map_err(|e| StarkError::Config(format!("Poseidon2 constants: {e:?}")))
}

impl ShapeAir {
    /// Build the AIR for `bucket` with a trace of `2^log_height` rows and
    /// no layout.
    pub fn new(bucket: Bucket, log_height: usize) -> Result<Self, StarkError> {
        Self::build(bucket, log_height, None)
    }

    /// Build the AIR for records of `layout` in `bucket`.
    pub fn with_layout(
        bucket: Bucket,
        log_height: usize,
        layout: &FixedLayout,
    ) -> Result<Self, StarkError> {
        Self::build(bucket, log_height, Some(Schema::new(layout, bucket)?))
    }

    fn build(
        bucket: Bucket,
        log_height: usize,
        schema: Option<Schema>,
    ) -> Result<Self, StarkError> {
        let height = 1usize << log_height;
        if height < bucket.used_rows() {
            return Err(StarkError::Config(format!(
                "trace height {height} below the {} rows the statement uses",
                bucket.used_rows()
            )));
        }
        let mut selectors = selectors(bucket.blocks(), height);
        selectors.extend(schema_selectors(schema.as_ref(), bucket, height));
        Ok(Self {
            bucket,
            log_height,
            perm: PermAir::new(perm_constants()?),
            selectors,
            schema,
        })
    }

    /// The layout's row plan, if the statement proves one.
    pub const fn schema(&self) -> Option<&Schema> {
        self.schema.as_ref()
    }

    /// The bucket this AIR proves.
    pub const fn bucket(&self) -> Bucket {
        self.bucket
    }

    /// log2 of the trace height (before zero-knowledge padding).
    pub const fn log_height(&self) -> usize {
        self.log_height
    }

    /// Trace height (before zero-knowledge padding).
    pub const fn height(&self) -> usize {
        1 << self.log_height
    }
}

fn selectors(n: usize, height: usize) -> Vec<Vec<Val>> {
    let ranges = [
        (0, 0),
        (1, 1),
        (2, n + 1),
        (3, n + 2),
        (3, 3),
        (3, n + 1),
        (n + 2, n + 2),
        (n + 3, n + 3),
    ];
    ranges
        .iter()
        .map(|&(a, b)| {
            (0..height)
                .map(|r| Val::from_bool(a <= r && r <= b))
                .collect()
        })
        .collect()
}

impl BaseAir<Val> for ShapeAir {
    fn width(&self) -> usize {
        col::NUM_COLS
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        let mut cols: Vec<usize> = (col::E..col::E + WIDTH).collect();
        cols.extend(col::H..col::H + WIDTH);
        cols.extend(col::PT..=col::S2);
        cols.extend(col::ZF..col::NUM_COLS);
        cols
    }

    fn num_periodic_columns(&self) -> usize {
        sel::COUNT + schema::NUM_SELECTORS
    }

    fn periodic_columns(&self) -> Cow<'_, [Vec<Val>]> {
        Cow::Borrowed(&self.selectors)
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }

    fn num_public_values(&self) -> usize {
        NUM_PUBLIC_VALUES
    }
}

/// Current and next row, copied out of the builder's window.
pub(crate) struct Rows<V> {
    pub(crate) local: Vec<V>,
    pub(crate) next: Vec<V>,
}

impl<AB: AirBuilder<F = Val>> Air<AB> for ShapeAir {
    fn eval(&self, builder: &mut AB) {
        let mut sub = SubAirBuilder::<AB, PermAir, AB::Var>::new(builder, col::E..col::H);
        self.perm.eval(&mut sub);
        let mut sub = SubAirBuilder::<AB, PermAir, AB::Var>::new(builder, col::H..col::PT);
        self.perm.eval(&mut sub);

        let main = builder.main();
        let rows = Rows {
            local: main.current_slice().to_vec(),
            next: main.next_slice().to_vec(),
        };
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

        eval_init(
            builder,
            s[sel::INIT].clone(),
            &rows.local,
            self.bucket.blocks(),
        );
        eval_chaining(builder, &s, &rows, &pubs);
        eval_padding(builder, &s, &rows);
        schema::eval(builder, &s, &rows, self.schema.as_ref().map(Schema::header));
    }
}

fn konst<AB: AirBuilder>(x: u32) -> AB::Expr {
    AB::Expr::from_u32(x)
}

fn eval_init<AB: AirBuilder>(builder: &mut AB, s: AB::Expr, local: &[AB::Var], n: usize) {
    let n = u32::try_from(n).unwrap_or(u32::MAX);
    let mut b = builder.when(s);
    for j in 0..NONCE_ELEMS {
        b.assert_eq(local[col::E + KEY_ELEMS + j], local[col::H + j]);
    }
    let enc_tail = [DOMAIN_ENC, n, VERSION, 0];
    for (k, c) in enc_tail.iter().enumerate() {
        b.assert_eq(local[col::E + KEY_ELEMS + NONCE_ELEMS + k], konst::<AB>(*c));
    }
    let mut hash_tail = [0u32; WIDTH - NONCE_ELEMS];
    hash_tail[RATE - NONCE_ELEMS] = DOMAIN_HASH;
    hash_tail[RATE - NONCE_ELEMS + 1] = n;
    hash_tail[RATE - NONCE_ELEMS + 2] = VERSION;
    for (k, c) in hash_tail.iter().enumerate() {
        b.assert_eq(local[col::H + NONCE_ELEMS + k], konst::<AB>(*c));
    }
}

/// `next.input = local.output + absorbed` on the rate (missing entries are
/// zero); the capacity passes through.
fn chain<AB: AirBuilder>(
    builder: &mut AB,
    s: AB::Expr,
    rows: &Rows<AB::Var>,
    base: usize,
    absorbed: &[AB::Expr],
) {
    let out = perm_out(base);
    let mut b = builder.when(s);
    for j in 0..WIDTH {
        let add = absorbed.get(j).cloned().unwrap_or(AB::Expr::ZERO);
        b.assert_eq(rows.next[base + j], rows.local[out + j] + add);
    }
}

fn eval_chaining<AB: AirBuilder>(
    builder: &mut AB,
    s: &[AB::Expr],
    rows: &Rows<AB::Var>,
    pubs: &[AB::Expr],
) {
    let program = &pubs[PUB_PROGRAM..PUB_PROGRAM + ID_ELEMS];
    let sector = &pubs[PUB_SECTOR..PUB_SECTOR + ID_ELEMS];
    for base in [col::E, col::H] {
        chain(builder, s[sel::INIT].clone(), rows, base, program);
        chain(builder, s[sel::AAD1].clone(), rows, base, sector);
    }
    let vars = |row: &[AB::Var], start: usize| -> Vec<AB::Expr> {
        row[start..start + RATE]
            .iter()
            .map(|v| (*v).into())
            .collect()
    };
    let into = s[sel::INTO_DATA].clone();
    chain(
        builder,
        into.clone(),
        rows,
        col::E,
        &vars(&rows.next, col::PT),
    );
    chain(builder, into, rows, col::H, &vars(&rows.next, col::E));
    let tag = vars(&rows.local, perm_out(col::E));
    chain(builder, s[sel::LAST_DATA].clone(), rows, col::H, &tag);

    let mut b = builder.when(s[sel::FINAL].clone());
    for j in 0..DIGEST_ELEMS {
        b.assert_eq(
            rows.local[perm_out(col::H) + j],
            pubs[PUB_DIGEST + j].clone(),
        );
    }
}

fn eval_padding<AB: AirBuilder>(builder: &mut AB, s: &[AB::Expr], rows: &Rows<AB::Var>) {
    eval_mask(builder, s[sel::DATA].clone(), rows);
    eval_tail(builder, s[sel::DATA].clone(), rows);
    let (local, next) = (&rows.local, &rows.next);
    let mask_sum = |row: &[AB::Var]| -> AB::Expr {
        row[col::MASK..col::MASK + RATE]
            .iter()
            .map(|v| (*v).into())
            .sum()
    };

    let mut b = builder.when(s[sel::FIRST_DATA].clone());
    b.assert_one(local[col::MASK]);
    b.assert_eq(local[col::LEN], local[col::PT]);
    b.assert_eq(local[col::ACC], mask_sum(local));

    let mut b = builder.when(s[sel::DATA_DATA].clone());
    b.assert_eq(next[col::ACC], local[col::ACC] + mask_sum(next));
    for c in [col::LEN, col::S1, col::S2] {
        b.assert_eq(next[c], local[c]);
    }
    b.assert_zero(next[col::MASK] * (AB::Expr::ONE - local[col::MASK + RATE - 1]));

    // len = 3 * (acc - 1) - s, where s = s1 + 2 * s2 unused bytes.
    let mut b = builder.when(s[sel::LAST_DATA].clone());
    let used = (local[col::ACC] - AB::Expr::ONE) * AB::Expr::from_u32(3);
    let unused = local[col::S1] + local[col::S2] * AB::Expr::TWO;
    b.assert_eq(local[col::LEN], used - unused);

    builder
        .when(s[sel::FINAL].clone())
        .assert_zero(local[col::MASK]);
}

/// Mask is boolean, non-increasing, and zeroes every unused element.
fn eval_mask<AB: AirBuilder>(builder: &mut AB, s: AB::Expr, rows: &Rows<AB::Var>) {
    let local = &rows.local;
    let mut b = builder.when(s);
    for j in 0..RATE {
        let m = local[col::MASK + j];
        b.assert_bool(m);
        b.assert_zero(local[col::PT + j] * (AB::Expr::ONE - m));
        if j + 1 < RATE {
            b.assert_zero(local[col::MASK + j + 1] * (AB::Expr::ONE - m));
        }
    }
}

/// The boundary element fits in 24 bits with its `s` top bytes zero.
fn eval_tail<AB: AirBuilder>(builder: &mut AB, s: AB::Expr, rows: &Rows<AB::Var>) {
    let (local, next) = (&rows.local, &rows.next);
    let edge = |j: usize| -> AB::Expr {
        let following = if j + 1 < RATE {
            local[col::MASK + j + 1]
        } else {
            next[col::MASK]
        };
        local[col::MASK + j] - following
    };
    let tail: AB::Expr = (0..RATE).map(|j| local[col::PT + j] * edge(j)).sum();
    let bits: AB::Expr = (0..col::NUM_BITS)
        .map(|i| local[col::BITS + i] * AB::Expr::from_u32(1 << i))
        .sum();
    let (s1, s2) = (local[col::S1], local[col::S2]);

    let mut b = builder.when(s);
    b.assert_eq(local[col::TAIL], tail);
    b.assert_eq(local[col::TAIL], bits);
    b.assert_bool(s1);
    b.assert_bool(s2);
    b.assert_zero(s1 * s2);
    for i in 0..col::NUM_BITS {
        let bit = local[col::BITS + i];
        b.assert_bool(bit);
        if i >= 16 {
            b.assert_zero(bit * (s1 + s2));
        } else if i >= 8 {
            b.assert_zero(bit * s2);
        }
    }
}
