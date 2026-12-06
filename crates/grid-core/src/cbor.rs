use serde::{de::DeserializeOwned, Serialize};

use crate::GridError;

/// Encode a value to canonical CBOR (RFC 8949 deterministic encoding).
pub fn encode_canonical<T: Serialize>(value: &T) -> Result<Vec<u8>, GridError> {
    let mut buf = Vec::new();
    ciborium::into_writer(value, &mut buf).map_err(|e| GridError::Encode(e.to_string()))?;
    Ok(buf)
}

/// Decode a value from canonical CBOR bytes, strictly.
///
/// The input must hold exactly one CBOR item (trailing bytes are rejected)
/// and must be byte-for-byte the encoding [`encode_canonical`] produces for
/// the decoded value. This rejects every alternative encoding of the same
/// value: non-minimal integer or length headers, indefinite-length items,
/// unknown or reordered map keys, explicit `null` for skipped optional
/// fields, and so on. Each value therefore has exactly one accepted
/// encoding, so hashes and signatures over encoded bytes cannot be
/// malleated.
///
/// Cost: the decoded value is re-encoded once, so a call costs one extra
/// encode (time and a temporary buffer the size of the input) on top of the
/// decode. Use [`decode_cbor_lenient`] where the bytes are not hashed,
/// signed or compared and interoperability matters more than strictness.
pub fn decode_canonical<T: Serialize + DeserializeOwned>(bytes: &[u8]) -> Result<T, GridError> {
    let value: T = decode_cbor_lenient(bytes)?;
    let reencoded = encode_canonical(&value)?;
    if reencoded != bytes {
        return Err(GridError::Decode("non-canonical CBOR encoding".into()));
    }
    Ok(value)
}

/// Decode a value from CBOR bytes, rejecting only trailing bytes.
///
/// Unlike [`decode_canonical`] this accepts any valid CBOR encoding of the
/// value (for example non-minimal integers), so it must not be used where
/// the encoded bytes are hashed, signed or used as an identity.
pub fn decode_cbor_lenient<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, GridError> {
    let mut reader = bytes;
    let value: T =
        ciborium::from_reader(&mut reader).map_err(|e| GridError::Decode(e.to_string()))?;
    if !reader.is_empty() {
        return Err(GridError::Decode(format!(
            "{} trailing bytes after CBOR item",
            reader.len()
        )));
    }
    Ok(value)
}

#[cfg(test)]
mod tests;
