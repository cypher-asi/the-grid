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
/// Used as a public circuit input (via `schema_hash`) to bind Groth16
/// proofs to a specific message structure without revealing plaintext.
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
                return Err(schema_error(&format!("duplicate key {key:?}")));
            }
            seen.push(key);
            let field = self
                .fields
                .iter()
                .find(|f| f.key == *key)
                .ok_or_else(|| schema_error(&format!("undeclared key {key:?}")))?;
            field.check_value(value)?;
        }
        match self
            .fields
            .iter()
            .find(|f| !f.optional && !seen.contains(&f.key.as_str()))
        {
            Some(missing) => Err(schema_error(&format!(
                "missing required key {:?}",
                missing.key
            ))),
            None => Ok(()),
        }
    }
}

impl FieldDef {
    fn check_value(&self, value: &Value) -> Result<(), GridError> {
        if self.optional && value.is_null() {
            return Ok(());
        }
        if self.value_type.matches(value) {
            Ok(())
        } else {
            Err(schema_error(&format!(
                "key {:?} is not of type {:?}",
                self.key, self.value_type
            )))
        }
    }
}

impl CborType {
    /// Whether `value` is of this CBOR type. Tagged values and floats match
    /// no type.
    fn matches(self, value: &Value) -> bool {
        match (self, value) {
            (Self::UnsignedInt, Value::Integer(i)) => i128::from(*i) >= 0,
            (Self::NegativeInt, Value::Integer(i)) => i128::from(*i) < 0,
            (Self::ByteString, Value::Bytes(_))
            | (Self::TextString, Value::Text(_))
            | (Self::Array, Value::Array(_))
            | (Self::Map, Value::Map(_))
            | (Self::Bool, Value::Bool(_))
            | (Self::Null, Value::Null) => true,
            _ => false,
        }
    }
}

fn schema_error(detail: &str) -> GridError {
    GridError::InvalidPayload(format!("schema violation: {detail}"))
}

/// Proof system selector for per-program verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProofSystem {
    None,
    Groth16,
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
        let groth16 = ProofSystem::Groth16;
        let none = ProofSystem::None;

        let g_bytes = crate::encode_canonical(&groth16).expect("encode Groth16");
        let g_decoded: ProofSystem = crate::decode_canonical(&g_bytes).expect("decode Groth16");
        assert_eq!(groth16, g_decoded);

        let n_bytes = crate::encode_canonical(&none).expect("encode None");
        let n_decoded: ProofSystem = crate::decode_canonical(&n_bytes).expect("decode None");
        assert_eq!(none, n_decoded);
    }

    fn chat_schema() -> FieldSchema {
        let field = |key: &str, value_type, optional| FieldDef {
            key: key.into(),
            value_type,
            optional,
        };
        FieldSchema {
            program_name: "chat".into(),
            version: 1,
            fields: vec![
                field("text", CborType::TextString, false),
                field("n", CborType::UnsignedInt, false),
                field("blob", CborType::ByteString, true),
            ],
        }
    }

    fn encode(value: &Value) -> Vec<u8> {
        let mut buf = Vec::new();
        ciborium::into_writer(value, &mut buf).expect("encode");
        buf
    }

    fn map(pairs: Vec<(Value, Value)>) -> Vec<u8> {
        encode(&Value::Map(pairs))
    }

    fn text(s: &str) -> Value {
        Value::Text(s.into())
    }

    #[test]
    fn validate_cbor_accepts_conforming_entries() {
        let schema = chat_schema();
        let accepted = [
            map(vec![
                (text("text"), text("hi")),
                (text("n"), Value::from(3u8)),
            ]),
            map(vec![
                (text("n"), Value::from(0u8)),
                (text("text"), text("")),
                (text("blob"), Value::Bytes(vec![1, 2])),
            ]),
            map(vec![
                (text("text"), text("x")),
                (text("n"), Value::from(1u8)),
                (text("blob"), Value::Null),
            ]),
        ];
        for bytes in accepted {
            schema.validate_cbor(&bytes).expect("valid entry");
        }
    }

    #[test]
    fn validate_cbor_rejects_violations() {
        let schema = chat_schema();
        let ok = || vec![(text("text"), text("hi")), (text("n"), Value::from(1u8))];
        let with = |extra: (Value, Value)| {
            let mut pairs = ok();
            pairs.push(extra);
            map(pairs)
        };
        let mut trailing = map(ok());
        trailing.push(0x00);
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("not a map", encode(&text("hi"))),
            ("empty input", Vec::new()),
            ("trailing bytes", trailing),
            ("undeclared key", with((text("extra"), Value::from(1u8)))),
            ("duplicate key", with((text("n"), Value::from(2u8)))),
            ("non-text key", with((Value::from(1u8), Value::from(1u8)))),
            ("missing required", map(vec![(text("text"), text("hi"))])),
            (
                "wrong type",
                map(vec![
                    (text("text"), Value::from(1u8)),
                    (text("n"), Value::from(1u8)),
                ]),
            ),
            (
                "negative for unsigned",
                map(vec![
                    (text("text"), text("a")),
                    (text("n"), Value::from(-1i8)),
                ]),
            ),
            (
                "null for required",
                map(vec![
                    (text("text"), Value::Null),
                    (text("n"), Value::from(1u8)),
                ]),
            ),
            ("wrong optional type", with((text("blob"), text("no")))),
        ];
        for (name, bytes) in cases {
            assert!(schema.validate_cbor(&bytes).is_err(), "{name}");
        }
    }
}
