//! Schema conformance (p5-shape-b): range checks of every plaintext
//! element, byte flags, and the constraints a [`FixedLayout`] adds.
//!
//! Every data row carries, per slot `j`, 24 range bits with
//! `pt_j = sum(bit_i * 2^i)` and three byte flags `z0, z1, z2` ("byte k is
//! zero", `z0 => z1 => z2`, `bit_i * z_(i/8) = 0`). A layout turns into
//! periodic selectors that pin flags of fixed slots, force bools, zero absent
//! optional fields, and count the allowed bytes of variable fields against
//! their length element. See `docs/security/pq-hardening-plan.md`, "Phase 5
//! shape-b design".

use grid_core::{FixedLayout, LayoutKind, PlacedField};
use p3_air::AirBuilder;
use p3_field::{PrimeCharacteristicRing, PrimeField32};

use crate::StarkError;
use crate::air::{Rows, col, sel};
use crate::params::{Bucket, HEADER_ROWS, RATE, Val};

/// Number of layout selectors (periodic columns after `sel::COUNT`).
pub const NUM_SELECTORS: usize = 66;

/// Layout selector indices, relative to `sel::COUNT`.
mod idx {
    use super::RATE;
    pub const FIXED: usize = 0;
    pub const CONST: usize = FIXED + RATE;
    pub const BOOLV: usize = CONST + 3 * RATE;
    pub const PRES: usize = BOOLV + RATE;
    pub const VSTART0: usize = PRES + 1;
    pub const VSTART1: usize = VSTART0 + 1;
    pub const VBODY: usize = VSTART1 + 1;
    pub const VCONT: usize = VBODY + 1;
    pub const VEND: usize = VCONT + 1;
}

const RANGE_BITS: usize = 24;

/// What one slot of a row may hold.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Slot {
    /// Any 24-bit value (lengths, variable data, the header).
    #[default]
    Free,
    /// At most `allowed` low bytes non-zero; `boolean` also clears bits 1..7.
    Fixed { allowed: u8, boolean: bool },
}

const fn fixed(allowed: u8) -> Slot {
    Slot::Fixed {
        allowed,
        boolean: false,
    }
}

const BOOLEAN: Slot = Slot::Fixed {
    allowed: 1,
    boolean: true,
};

/// The variable field a row belongs to, in absolute plaintext indices.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct VarField {
    len_elem: usize,
    data_start: usize,
    data_end: usize,
}

/// The constraints of one plaintext row (one block).
#[derive(Clone, Debug, Default)]
struct RowSpec {
    slots: [Slot; RATE],
    presence: bool,
    var_start: Option<usize>,
    var_body: bool,
    var_cont: bool,
    var_end: bool,
    var: Option<VarField>,
}

/// A layout instantiated for one bucket, as row constraints.
#[derive(Clone, Debug)]
pub struct Schema {
    rows: Vec<RowSpec>,
    header: u32,
    hash: [u8; 32],
}

impl Schema {
    /// Place `layout` in `bucket`.
    pub fn new(layout: &FixedLayout, bucket: Bucket) -> Result<Self, StarkError> {
        let plan = layout
            .plan(bucket.blocks())
            .map_err(|e| StarkError::Config(e.to_string()))?;
        let mut rows = vec![RowSpec::default(); bucket.blocks()];
        let mut covered = vec![false; bucket.blocks()];
        covered[0] = true;
        for slot in &mut rows[0].slots[1..] {
            *slot = fixed(0);
        }
        for field in &plan.fields {
            place(&mut rows, field);
            for flag in &mut covered[field.row..field.row + field.rows] {
                *flag = true;
            }
        }
        for (row, _) in rows.iter_mut().zip(&covered).filter(|(_, c)| !**c) {
            row.slots = [fixed(0); RATE];
        }
        let header = u32::try_from(plan.content_len())
            .map_err(|_| StarkError::Config("layout too large".into()))?;
        Ok(Self {
            rows,
            header,
            hash: layout.hash(),
        })
    }

    /// The constant length header of every record.
    pub const fn header(&self) -> u32 {
        self.header
    }

    /// The layout hash (`ShapeProof::schema_hash`).
    pub const fn hash(&self) -> &[u8; 32] {
        &self.hash
    }
}

fn place(rows: &mut [RowSpec], field: &PlacedField) {
    let first = field.row;
    let vs = field.value_slot();
    if field.optional {
        rows[first].slots[0] = BOOLEAN;
        rows[first].presence = true;
    }
    match field.kind {
        LayoutKind::U64 => {
            for (j, slot) in rows[first].slots.iter_mut().enumerate().skip(vs) {
                *slot = match j - vs {
                    0 | 1 => fixed(3),
                    2 => fixed(2),
                    _ => fixed(0),
                };
            }
        }
        LayoutKind::Bool => {
            for (j, slot) in rows[first].slots.iter_mut().enumerate().skip(vs) {
                *slot = if j == vs { BOOLEAN } else { fixed(0) };
            }
        }
        LayoutKind::Bytes(_) | LayoutKind::Text(_) => {
            let last = first + field.rows - 1;
            let var = VarField {
                len_elem: field.elem(vs),
                data_start: field.elem(vs + 1),
                data_end: field.elem(0) + RATE * field.rows,
            };
            rows[first].var_start = Some(vs);
            for (r, row) in rows.iter_mut().enumerate().take(last + 1).skip(first) {
                row.var = Some(var);
                row.var_body = r > first;
                row.var_cont = r < last;
                row.var_end = r == last;
            }
        }
    }
}

/// The layout's periodic columns (all zero without a layout).
pub(crate) fn schema_selectors(
    schema: Option<&Schema>,
    bucket: Bucket,
    height: usize,
) -> Vec<Vec<Val>> {
    let mut out = vec![vec![Val::ZERO; height]; NUM_SELECTORS];
    let Some(schema) = schema else {
        return out;
    };
    for (block, spec) in schema.rows.iter().enumerate().take(bucket.blocks()) {
        let r = HEADER_ROWS + block;
        let mut set = |i: usize| out[i][r] = Val::ONE;
        for (j, slot) in spec.slots.iter().enumerate() {
            if let Slot::Fixed { allowed, boolean } = slot {
                set(idx::FIXED + j);
                for k in 0..3 {
                    if k >= usize::from(*allowed) {
                        set(idx::CONST + RATE * k + j);
                    }
                }
                if *boolean {
                    set(idx::BOOLV + j);
                }
            }
        }
        let flags = [
            (spec.presence, idx::PRES),
            (spec.var_start == Some(0), idx::VSTART0),
            (spec.var_start == Some(1), idx::VSTART1),
            (spec.var_body, idx::VBODY),
            (spec.var_cont, idx::VCONT),
            (spec.var_end, idx::VEND),
        ];
        for (on, i) in flags {
            if on {
                set(i);
            }
        }
    }
    out
}

fn z<AB: AirBuilder>(row: &[AB::Var], slot: usize, byte: usize) -> AB::Expr {
    row[col::ZF + 3 * slot + byte].into()
}

/// Bytes of `slot` that may be non-zero: `3 - z0 - z1 - z2`.
fn allowed<AB: AirBuilder>(row: &[AB::Var], slot: usize) -> AB::Expr {
    AB::Expr::from_u32(3) - z::<AB>(row, slot, 0) - z::<AB>(row, slot, 1) - z::<AB>(row, slot, 2)
}

fn allowed_sum<AB: AirBuilder>(row: &[AB::Var], from: usize) -> AB::Expr {
    (from..RATE).map(|j| allowed::<AB>(row, j)).sum()
}

/// Allowed bytes form a prefix: a zero byte in `j` zeroes all of `j + 1`.
fn eval_prefix<AB: AirBuilder>(builder: &mut AB, s: AB::Expr, row: &[AB::Var], from: usize) {
    let mut b = builder.when(s);
    for j in from..RATE - 1 {
        b.assert_zero(z::<AB>(row, j, 2) * (AB::Expr::ONE - z::<AB>(row, j + 1, 0)));
    }
}

/// All schema constraints. `header` is the layout's constant length
/// header, `None` without a layout.
pub(crate) fn eval<AB: AirBuilder<F = Val>>(
    builder: &mut AB,
    s: &[AB::Expr],
    rows: &Rows<AB::Var>,
    header: Option<u32>,
) {
    eval_ranges(builder, s[sel::DATA].clone(), &rows.local);
    eval_fixed(builder, s, &rows.local);
    eval_variable(builder, s, rows);
    if let Some(header) = header {
        builder
            .when(s[sel::FIRST_DATA].clone())
            .assert_eq(rows.local[col::PT], AB::Expr::from_u32(header));
    }
}

/// Every plaintext element is 24 bits, with consistent byte flags.
fn eval_ranges<AB: AirBuilder<F = Val>>(builder: &mut AB, data: AB::Expr, local: &[AB::Var]) {
    let mut b = builder.when(data);
    for j in 0..RATE {
        let bits = col::RBITS + RANGE_BITS * j;
        let sum: AB::Expr = (0..RANGE_BITS)
            .map(|i| local[bits + i] * AB::Expr::from_u32(1 << i))
            .sum();
        b.assert_eq(local[col::PT + j], sum);
        for k in 0..3 {
            b.assert_bool(z::<AB>(local, j, k));
        }
        for k in 0..2 {
            b.assert_zero(z::<AB>(local, j, k) * (AB::Expr::ONE - z::<AB>(local, j, k + 1)));
        }
        for i in 0..RANGE_BITS {
            b.assert_bool(local[bits + i]);
            b.assert_zero(local[bits + i] * z::<AB>(local, j, i / 8));
        }
    }
}

/// Fixed slots, bools and presence.
fn eval_fixed<AB: AirBuilder<F = Val>>(builder: &mut AB, s: &[AB::Expr], local: &[AB::Var]) {
    let at = |i: usize| s[sel::COUNT + i].clone();
    for j in 0..RATE {
        for k in 0..3 {
            let target = at(idx::CONST + RATE * k + j);
            builder.assert_zero(at(idx::FIXED + j) * (z::<AB>(local, j, k) - target));
        }
        let bits = col::RBITS + RANGE_BITS * j;
        for i in 1..8 {
            builder.assert_zero(at(idx::BOOLV + j) * local[bits + i]);
        }
    }
    let absent = AB::Expr::ONE - local[col::PT];
    let mut b = builder.when(at(idx::PRES));
    for j in 1..RATE {
        b.assert_zero(absent.clone() * local[col::PT + j]);
    }
}

/// Variable fields: the allowed bytes are a prefix of exactly `FLEN`.
fn eval_variable<AB: AirBuilder<F = Val>>(builder: &mut AB, s: &[AB::Expr], rows: &Rows<AB::Var>) {
    let at = |i: usize| s[sel::COUNT + i].clone();
    let (local, next) = (&rows.local, &rows.next);
    for (start, len_slot) in [(idx::VSTART0, 0), (idx::VSTART1, 1)] {
        let mut b = builder.when(at(start));
        b.assert_eq(local[col::FLEN], local[col::PT + len_slot]);
        b.assert_eq(local[col::FACC], allowed_sum::<AB>(local, len_slot + 1));
        eval_prefix(builder, at(start), local, len_slot + 1);
    }
    eval_prefix(builder, at(idx::VBODY), local, 0);

    let mut b = builder.when(at(idx::VCONT));
    b.assert_eq(
        next[col::FACC],
        local[col::FACC] + allowed_sum::<AB>(next, 0),
    );
    b.assert_eq(next[col::FLEN], local[col::FLEN]);
    b.assert_zero(z::<AB>(local, RATE - 1, 2) * (AB::Expr::ONE - z::<AB>(next, 0, 0)));

    builder
        .when(at(idx::VEND))
        .assert_eq(local[col::FLEN], local[col::FACC]);
}

/// Fill the schema columns of the data row for `block`. `row` is the
/// row's slice from `col::PT` on; `pt` is the whole plaintext.
pub(crate) fn fill_row(row: &mut [Val], schema: Option<&Schema>, pt: &[Val], block: usize) {
    let spec = schema.and_then(|s| s.rows.get(block));
    let rel = |c: usize| c - col::PT;
    let mut acc = 0u32;
    let var = spec.and_then(|s| s.var);
    for j in 0..RATE {
        let abs = RATE * block + j;
        let value = pt[abs].as_canonical_u32();
        for i in 0..RANGE_BITS {
            row[rel(col::RBITS + RANGE_BITS * j + i)] = Val::from_bool((value >> i) & 1 == 1);
        }
        let allowed = match (spec.map(|s| s.slots[j]), var) {
            (Some(Slot::Fixed { allowed, .. }), _) => u32::from(allowed),
            (_, Some(v)) if (v.data_start..v.data_end).contains(&abs) => {
                let len = pt[v.len_elem].as_canonical_u32();
                let before = 3 * u32::try_from(abs - v.data_start).unwrap_or(u32::MAX);
                let allowed = len.saturating_sub(before).min(3);
                acc += allowed;
                allowed
            }
            _ => 3,
        };
        for k in 0..3u32 {
            row[rel(col::ZF + 3 * j) + k as usize] = Val::from_bool(k >= allowed);
        }
    }
    if let Some(v) = var {
        row[rel(col::FLEN)] = pt[v.len_elem];
        row[rel(col::FACC)] = Val::from_u32(acc + data_before(v, block, pt));
    }
}

/// Allowed bytes of the field's data elements in rows before `block`.
fn data_before(v: VarField, block: usize, pt: &[Val]) -> u32 {
    let len = pt[v.len_elem].as_canonical_u32();
    let row_start = RATE * block;
    let earlier = row_start.saturating_sub(v.data_start);
    let capacity = 3 * u32::try_from(earlier).unwrap_or(u32::MAX);
    len.min(capacity)
}
