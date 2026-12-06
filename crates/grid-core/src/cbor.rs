//! Canonical CBOR encoding and strict decoding.
//!
//! "Canonical" here means the exact bytes [`encode_canonical`] produces for a
//! value: ciborium's encoding with minimal-length integers and lengths,
//! definite-length containers, and struct fields in declaration order. Every
//! value therefore has exactly one accepted encoding, which is what makes
//! hashes and signatures over CBOR bytes meaningful.
//!
//! [`decode_canonical`] enforces that: it rejects trailing bytes and any
//! encoding that differs from the re-encoding of the decoded value.
//! [`decode_cbor_lenient`] skips the canonical-form check for data that a
//! different encoder may have produced.

use serde::{de::DeserializeOwned, Serialize};

use crate::GridError;

#[cfg(test)]
mod tests;

/// Encode a value to canonical CBOR.
pub fn encode_canonical<T: Serialize>(value: &T) -> Result<Vec<u8>, GridError> {
    let mut buf = Vec::new();
    ciborium::into_writer(value, &mut buf).map_err(|e| GridError::Encode(e.to_string()))?;
    Ok(buf)
}

/// Decode a value from canonical CBOR bytes, strictly.
///
/// Fails when `bytes` holds anything after the value, or when `bytes` is not
/// exactly what [`encode_canonical`] produces for the decoded value. The
/// second check is the canonical-form check: it catches non-minimal integers
/// and lengths, indefinite-length containers, reordered or unknown map keys,
/// explicit `null`s for skipped fields and any other alternative encoding.
///
/// Cost: one extra encoding pass and one allocation the size of the input,
/// plus a byte comparison, on every decode.
///
/// Use [`decode_cbor_lenient`] for data that is not produced by
/// [`encode_canonical`] of the same type (for example messages from peers
/// running an older schema that omitted `#[serde(default)]` fields).
pub fn decode_canonical<T: Serialize + DeserializeOwned>(bytes: &[u8]) -> Result<T, GridError> {
    let value: T = decode_cbor_lenient(bytes)?;
    let reencoded = encode_canonical(&value)?;
    if reencoded != bytes {
        return Err(GridError::Decode(
            "CBOR value is not in canonical form".to_owned(),
        ));
    }
    Ok(value)
}

/// Decode a single CBOR value without the canonical-form check.
///
/// Accepts any well-formed CBOR encoding of the value but still rejects
/// trailing bytes. Never hash or verify a signature over bytes decoded this
/// way without re-encoding them first.
pub fn decode_cbor_lenient<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, GridError> {
    let mut reader = bytes;
    let value: T =
        ciborium::from_reader(&mut reader).map_err(|e| GridError::Decode(e.to_string()))?;
    if !reader.is_empty() {
        return Err(GridError::Decode(format!(
            "{} trailing bytes after CBOR value",
            reader.len()
        )));
    }
    Ok(value)
}
