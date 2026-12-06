use ciborium::Value;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::GridError;

/// CBOR major type classification for field-shape validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CborType {
    UnsignedInt,
    NegativeInt,
    ByteString,
    TextString,
    Array,
    Map,
    Bool,
    Null,
}

/// A single field in a program's message schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldDef {
    pub key: String,
    pub value_type: CborType,
    /// If true, the field may be CBOR null.
    pub optional: bool,
}

/// Canonical schema for a program's message shape.
///
/// Public entries are checked against it directly ([`Self::validate_cbor`]);
/// `schema_hash` names it in shape proofs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldSchema {
    pub program_name: String,
    pub version: u32,
    pub fields: Vec<FieldDef>,
}

impl FieldSchema {
    /// Deterministic hash used as a public circuit input.
    ///
    /// `SHA-256(canonical_cbor(self))` — deterministic because canonical
    /// CBOR has a single valid encoding for any value.
    pub fn schema_hash(&self) -> [u8; 32] {
        // INVARIANT: FieldSchema fields are all CBOR-serializable primitives;
        // canonical encoding to a Vec cannot fail.
        let bytes = crate::encode_canonical(self).expect("FieldSchema is always serializable");
        Sha256::digest(&bytes).into()
    }

    /// Check a plaintext CBOR entry against this schema.
    ///
    /// The entry must be exactly one CBOR map (no trailing bytes) whose keys
    /// are distinct text strings, each declared by the schema. Every
    /// non-optional field must be present. Each value must have its field's
    /// [`CborType`]; an optional field may also be absent or `null`.
    pub fn validate_cbor(&self, bytes: &[u8]) -> Result<(), GridError> {
        let value: Value = crate::decode_cbor_lenient(bytes)?;
        let Value::Map(entries) = value else {
            return Err(schema_error("entry is not a CBOR map"));
        };
        let mut seen: Vec<&str> = Vec::with_capacity(entries.len());
        for (key, value) in &entries {
            let Value::Text(key) = key else {
                return Err(schema_error("map key is not a text string"));
            };
            if seen.contains(&key.as_str()) {
                return Err(schema_error(&format!("duplicate field `{key}`")));
            }
            seen.push(key);
            let field = self
                .fields
                .iter()
                .find(|f| f.key == *key)
                .ok_or_else(|| schema_error(&format!("undeclared field `{key}`")))?;
            check_field_type(field, value)?;
        }
        if let Some(missing) = self
            .fields
            .iter()
            .find(|f| !f.optional && !seen.contains(&f.key.as_str()))
        {
            return Err(schema_error(&format!("missing field `{}`", missing.key)));
        }
        Ok(())
    }
}

fn schema_error(detail: &str) -> GridError {
    GridError::InvalidPayload(format!("schema: {detail}"))
}

fn check_field_type(field: &FieldDef, value: &Value) -> Result<(), GridError> {
    if field.optional && value.is_null() {
        return Ok(());
    }
    let actual = match value {
        Value::Integer(i) if i128::from(*i) >= 0 => CborType::UnsignedInt,
        Value::Integer(_) => CborType::NegativeInt,
        Value::Bytes(_) => CborType::ByteString,
        Value::Text(_) => CborType::TextString,
        Value::Array(_) => CborType::Array,
        Value::Map(_) => CborType::Map,
        Value::Bool(_) => CborType::Bool,
        Value::Null => CborType::Null,
        _ => {
            return Err(schema_error(&format!(
                "field `{}` has an unsupported type",
                field.key
            )))
        }
    };
    if actual == field.value_type {
        Ok(())
    } else {
        Err(schema_error(&format!(
            "field `{}` is {actual:?}, expected {:?}",
            field.key, field.value_type
        )))
    }
}

/// Proof system selector for per-program verification.
///
/// The program's rules choose the system; a proof's own `proof_system`
/// field must agree with it and is never used to pick the verifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProofSystem {
    /// No shape proof.
    None,
    /// Zero-knowledge Plonky3 STARK over KoalaBear (`grid-proof-stark`).
    Stark,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_hash_deterministic() {
        let schema1 = FieldSchema {
            program_name: "test".into(),
            version: 1,
            fields: vec![
                FieldDef {
                    key: "a".into(),
                    value_type: CborType::TextString,
                    optional: false,
                },
                FieldDef {
                    key: "b".into(),
                    value_type: CborType::UnsignedInt,
                    optional: true,
                },
            ],
        };
        let schema2 = FieldSchema {
            program_name: "test".into(),
            version: 1,
            fields: vec![
                FieldDef {
                    key: "a".into(),
                    value_type: CborType::TextString,
                    optional: false,
                },
                FieldDef {
                    key: "b".into(),
                    value_type: CborType::UnsignedInt,
                    optional: true,
                },
            ],
        };
        assert_eq!(schema1.schema_hash(), schema2.schema_hash());
    }

    #[test]
    fn schema_hash_changes_on_different_fields() {
        let schema1 = FieldSchema {
            program_name: "test".into(),
            version: 1,
            fields: vec![FieldDef {
                key: "a".into(),
                value_type: CborType::TextString,
                optional: false,
            }],
        };
        let schema2 = FieldSchema {
            program_name: "test".into(),
            version: 1,
            fields: vec![FieldDef {
                key: "b".into(),
                value_type: CborType::ByteString,
                optional: true,
            }],
        };
        assert_ne!(schema1.schema_hash(), schema2.schema_hash());
    }

    #[test]
    fn proof_system_serialization_round_trip() {
        let stark = ProofSystem::Stark;
        let none = ProofSystem::None;

        let s_bytes = crate::encode_canonical(&stark).expect("encode Stark");
        let s_decoded: ProofSystem = crate::decode_canonical(&s_bytes).expect("decode Stark");
        assert_eq!(stark, s_decoded);

        let n_bytes = crate::encode_canonical(&none).expect("encode None");
        let n_decoded: ProofSystem = crate::decode_canonical(&n_bytes).expect("decode None");
        assert_eq!(none, n_decoded);
    }

    fn note_schema() -> FieldSchema {
        let field = |key: &str, value_type, optional| FieldDef {
            key: key.into(),
            value_type,
            optional,
        };
        FieldSchema {
            program_name: "note".into(),
            version: 1,
            fields: vec![
                field("body", CborType::TextString, false),
                field("n", CborType::UnsignedInt, true),
            ],
        }
    }

    fn cbor(value: &Value) -> Vec<u8> {
        let mut buf = Vec::new();
        ciborium::into_writer(value, &mut buf).expect("encode");
        buf
    }

    fn map(entries: Vec<(&str, Value)>) -> Value {
        Value::Map(
            entries
                .into_iter()
                .map(|(k, v)| (Value::Text(k.into()), v))
                .collect(),
        )
    }

    #[test]
    fn validate_cbor_accepts_matching_entries() {
        let schema = note_schema();
        let ok = [
            map(vec![("body", Value::Text("hi".into()))]),
            map(vec![
                ("body", Value::Text("hi".into())),
                ("n", Value::Integer(3.into())),
            ]),
            map(vec![("body", Value::Text("hi".into())), ("n", Value::Null)]),
        ];
        for value in ok {
            schema.validate_cbor(&cbor(&value)).expect("valid");
        }
    }

    #[test]
    fn validate_cbor_rejects_mismatches() {
        let schema = note_schema();
        let mut trailing = cbor(&map(vec![("body", Value::Text("hi".into()))]));
        trailing.push(0);
        let cases: Vec<(&str, Vec<u8>)> = vec![
            (
                "wrong type",
                cbor(&map(vec![("body", Value::Integer(1.into()))])),
            ),
            (
                "undeclared",
                cbor(&map(vec![
                    ("body", Value::Text("hi".into())),
                    ("x", Value::Null),
                ])),
            ),
            ("missing", cbor(&map(vec![("n", Value::Integer(1.into()))]))),
            ("not a map", cbor(&Value::Text("hi".into()))),
            ("trailing bytes", trailing),
            ("empty", Vec::new()),
            ("required null", cbor(&map(vec![("body", Value::Null)]))),
        ];
        for (label, bytes) in cases {
            assert!(schema.validate_cbor(&bytes).is_err(), "{label}");
        }
    }
}
