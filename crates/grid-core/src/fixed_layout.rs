//! Fixed record layouts: the plaintext encoding whose schema conformance a
//! STARK shape proof can show (PQ Phase 5, p5-shape-b).
//!
//! A record is a sequence of 24-bit elements, 3 little-endian bytes each,
//! arranged in rows of [`ROW_ELEMS`] elements (one cipher block). Row 0
//! holds the cipher's length header and [`ROW_ELEMS`]` - 1` reserved zero
//! elements; every field starts on its own row and its unused slots are
//! zero. See `docs/security/pq-hardening-plan.md`, "Phase 5 shape-b design".

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{CborType, FieldSchema, GridError};

/// Elements per row (the cipher's rate).
pub const ROW_ELEMS: usize = 12;
/// Bytes carried by one element.
pub const ELEM_BYTES: usize = 3;
/// Domain prefix of [`FixedLayout::hash`].
const HASH_DOMAIN: &[u8] = b"grid/fixed-layout/v1";

/// How many rows a variable-length field takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FieldRows {
    /// A fixed number of rows.
    Fixed(u16),
    /// Every row left in the bucket (last field only).
    Rest,
}

/// The kind of one field and its place in the record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LayoutKind {
    /// Unsigned integer: three limbs of 24, 24 and 16 bits.
    U64,
    /// One element in {0, 1}.
    Bool,
    /// A length element, then the bytes.
    Bytes(FieldRows),
    /// Like `Bytes`; UTF-8 is checked by readers, not proved.
    Text(FieldRows),
}

impl LayoutKind {
    /// The schema type this kind stands for.
    pub const fn cbor_type(self) -> CborType {
        match self {
            Self::U64 => CborType::UnsignedInt,
            Self::Bool => CborType::Bool,
            Self::Bytes(_) => CborType::ByteString,
            Self::Text(_) => CborType::TextString,
        }
    }

    const fn rows(self) -> FieldRows {
        match self {
            Self::U64 | Self::Bool => FieldRows::Fixed(1),
            Self::Bytes(rows) | Self::Text(rows) => rows,
        }
    }
}

/// One field of a [`FixedLayout`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayoutField {
    pub key: String,
    pub kind: LayoutKind,
    /// Optional fields start their row with a presence element.
    pub optional: bool,
}

/// A program's fixed record layout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixedLayout {
    pub name: String,
    pub version: u32,
    pub fields: Vec<LayoutField>,
}

/// One field's value in a record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldValue {
    /// An optional field that is not present.
    Absent,
    U64(u64),
    Bool(bool),
    Bytes(Vec<u8>),
    Text(String),
}

/// A field placed in the rows of one bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlacedField {
    pub kind: LayoutKind,
    pub optional: bool,
    /// First row (row 0 is the header row).
    pub row: usize,
    /// Rows the field takes.
    pub rows: usize,
}

impl PlacedField {
    /// Slot of the first value element (after the presence element).
    pub const fn value_slot(&self) -> usize {
        self.optional as usize
    }

    /// Data elements of a variable field (after presence and length).
    pub const fn data_elems(&self) -> usize {
        ROW_ELEMS * self.rows - 1 - self.value_slot()
    }

    /// Largest length of a variable field, in bytes.
    pub const fn capacity_bytes(&self) -> usize {
        ELEM_BYTES * self.data_elems()
    }

    /// Element index (in the whole plaintext) of `slot` in the field's
    /// first row, counting further rows on.
    pub const fn elem(&self, slot: usize) -> usize {
        ROW_ELEMS * self.row + slot
    }
}

/// A layout instantiated for a bucket of `blocks` rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayoutPlan {
    pub blocks: usize,
    pub fields: Vec<PlacedField>,
}

impl FixedLayout {
    /// The schema hash a shape proof of this layout carries.
    pub fn hash(&self) -> [u8; 32] {
        // INVARIANT: the layout is plain strings, integers and enums;
        // encoding to a Vec cannot fail.
        let bytes = crate::encode_canonical(self).expect("FixedLayout is always serializable");
        let mut hasher = Sha256::new();
        hasher.update(HASH_DOMAIN);
        hasher.update(bytes);
        hasher.finalize().into()
    }

    /// Check that this layout describes exactly the fields of `schema`.
    pub fn check_against(&self, schema: &FieldSchema) -> Result<(), GridError> {
        if self.fields.len() != schema.fields.len() {
            return Err(layout_error("field count differs from the schema"));
        }
        for field in &self.fields {
            let def = schema
                .fields
                .iter()
                .find(|d| d.key == field.key)
                .ok_or_else(|| layout_error(&format!("`{}` is not in the schema", field.key)))?;
            if def.value_type != field.kind.cbor_type() || def.optional != field.optional {
                return Err(layout_error(&format!(
                    "`{}` does not match the schema",
                    field.key
                )));
            }
        }
        Ok(())
    }

    /// Place the fields in a bucket of `blocks` rows.
    pub fn plan(&self, blocks: usize) -> Result<LayoutPlan, GridError> {
        let mut fields = Vec::with_capacity(self.fields.len());
        let mut row = 1;
        for (index, field) in self.fields.iter().enumerate() {
            let is_last = index + 1 == self.fields.len();
            let rows = match field.kind.rows() {
                FieldRows::Fixed(n) => usize::from(n),
                FieldRows::Rest if is_last => blocks.saturating_sub(row),
                FieldRows::Rest => {
                    return Err(layout_error("only the last field may take the rest"))
                }
            };
            if rows == 0 {
                return Err(layout_error(&format!("`{}` has no rows", field.key)));
            }
            fields.push(PlacedField {
                kind: field.kind,
                optional: field.optional,
                row,
                rows,
            });
            row += rows;
        }
        if row > blocks {
            return Err(layout_error(&format!(
                "layout needs {row} rows, the bucket has {blocks}"
            )));
        }
        Ok(LayoutPlan { blocks, fields })
    }
}

impl LayoutPlan {
    /// Content bytes of every record of this plan: all elements but the
    /// header, 3 bytes each.
    pub const fn content_len(&self) -> usize {
        ELEM_BYTES * (ROW_ELEMS * self.blocks - 1)
    }

    /// Encode a record (one value per field, in layout order) as content
    /// bytes.
    pub fn encode(&self, values: &[FieldValue]) -> Result<Vec<u8>, GridError> {
        if values.len() != self.fields.len() {
            return Err(layout_error("one value per field expected"));
        }
        let mut elems = vec![0u32; ROW_ELEMS * self.blocks];
        for (field, value) in self.fields.iter().zip(values) {
            encode_field(field, value, &mut elems)?;
        }
        Ok(elems_to_content(&elems[1..]))
    }

    /// Decode content bytes, rejecting every encoding [`Self::encode`]
    /// would not produce.
    pub fn decode(&self, content: &[u8]) -> Result<Vec<FieldValue>, GridError> {
        if content.len() != self.content_len() {
            return Err(layout_error("content length does not match the layout"));
        }
        let mut elems = vec![0u32];
        elems.extend(content.chunks(ELEM_BYTES).map(|c| {
            c.iter()
                .rev()
                .fold(0u32, |acc, b| (acc << 8) | u32::from(*b))
        }));
        let mut used = vec![false; elems.len()];
        used[0] = true;
        let mut values = Vec::with_capacity(self.fields.len());
        for field in &self.fields {
            values.push(decode_field(field, &elems, &mut used)?);
        }
        let stray = elems.iter().zip(&used).any(|(e, u)| !u && *e != 0);
        if stray {
            return Err(layout_error("non-zero element outside every field"));
        }
        Ok(values)
    }
}

fn layout_error(detail: &str) -> GridError {
    GridError::InvalidPayload(format!("fixed layout: {detail}"))
}

fn elems_to_content(elems: &[u32]) -> Vec<u8> {
    elems
        .iter()
        .flat_map(|e| {
            let b = e.to_le_bytes();
            [b[0], b[1], b[2]]
        })
        .collect()
}

fn encode_field(
    field: &PlacedField,
    value: &FieldValue,
    elems: &mut [u32],
) -> Result<(), GridError> {
    let at = field.elem(field.value_slot());
    if field.optional {
        elems[field.elem(0)] = u32::from(!matches!(value, FieldValue::Absent));
    }
    match (field.kind, value) {
        (_, FieldValue::Absent) if field.optional => Ok(()),
        (_, FieldValue::Absent) => Err(layout_error("required field is absent")),
        (LayoutKind::U64, FieldValue::U64(v)) => {
            elems[at] = (*v & 0xFF_FFFF) as u32;
            elems[at + 1] = ((*v >> 24) & 0xFF_FFFF) as u32;
            elems[at + 2] = (*v >> 48) as u32;
            Ok(())
        }
        (LayoutKind::Bool, FieldValue::Bool(b)) => {
            elems[at] = u32::from(*b);
            Ok(())
        }
        (LayoutKind::Bytes(_), FieldValue::Bytes(bytes)) => encode_bytes(field, bytes, elems),
        (LayoutKind::Text(_), FieldValue::Text(text)) => {
            encode_bytes(field, text.as_bytes(), elems)
        }
        _ => Err(layout_error("value does not match the field kind")),
    }
}

fn encode_bytes(field: &PlacedField, bytes: &[u8], elems: &mut [u32]) -> Result<(), GridError> {
    if bytes.len() > field.capacity_bytes() {
        return Err(layout_error(&format!(
            "{} bytes exceed the field's {}",
            bytes.len(),
            field.capacity_bytes()
        )));
    }
    let at = field.elem(field.value_slot());
    // INVARIANT: capacity_bytes < 2^24 for any bucket that fits in memory.
    elems[at] = bytes.len() as u32;
    for (i, chunk) in bytes.chunks(ELEM_BYTES).enumerate() {
        elems[at + 1 + i] = chunk
            .iter()
            .rev()
            .fold(0u32, |acc, b| (acc << 8) | u32::from(*b));
    }
    Ok(())
}

fn decode_field(
    field: &PlacedField,
    elems: &[u32],
    used: &mut [bool],
) -> Result<FieldValue, GridError> {
    let first = field.elem(0);
    let end = first + ROW_ELEMS * field.rows;
    for flag in &mut used[first..end] {
        *flag = true;
    }
    let region = &elems[first..end];
    let values = &region[field.value_slot()..];
    if field.optional {
        match region[0] {
            0 if region.iter().all(|e| *e == 0) => return Ok(FieldValue::Absent),
            0 => return Err(layout_error("absent field has non-zero elements")),
            1 => {}
            _ => return Err(layout_error("presence is not 0 or 1")),
        }
    }
    match field.kind {
        LayoutKind::U64 => {
            let [l0, l1, l2] = [values[0], values[1], values[2]];
            if l0 >= 1 << 24
                || l1 >= 1 << 24
                || l2 >= 1 << 16
                || values[3..].iter().any(|e| *e != 0)
            {
                return Err(layout_error("malformed u64"));
            }
            Ok(FieldValue::U64(
                u64::from(l0) | (u64::from(l1) << 24) | (u64::from(l2) << 48),
            ))
        }
        LayoutKind::Bool => match (values[0], values[1..].iter().all(|e| *e == 0)) {
            (0, true) => Ok(FieldValue::Bool(false)),
            (1, true) => Ok(FieldValue::Bool(true)),
            _ => Err(layout_error("malformed bool")),
        },
        LayoutKind::Bytes(_) => decode_bytes(field, values).map(FieldValue::Bytes),
        LayoutKind::Text(_) => {
            let bytes = decode_bytes(field, values)?;
            String::from_utf8(bytes)
                .map(FieldValue::Text)
                .map_err(|_| layout_error("text is not UTF-8"))
        }
    }
}

fn decode_bytes(field: &PlacedField, values: &[u32]) -> Result<Vec<u8>, GridError> {
    let len = values[0] as usize;
    if len > field.capacity_bytes() {
        return Err(layout_error("length exceeds the field's capacity"));
    }
    let mut bytes = elems_to_content(&values[1..]);
    if bytes[len..].iter().any(|b| *b != 0) {
        return Err(layout_error("non-zero byte after the field's length"));
    }
    bytes.truncate(len);
    Ok(bytes)
}

#[cfg(test)]
#[path = "fixed_layout_tests.rs"]
mod tests;
