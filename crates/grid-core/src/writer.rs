//! Channel modes and append writer signatures.
//!
//! Every append names a [`ChannelMode`] and, unless it comes from a service
//! inside the receiving node, carries a [`WriterSignature`]: an ML-DSA-87
//! signature by the writer over [`append_signing_bytes`]. The mode is part
//! of the signed bytes, so an encrypted entry cannot be replayed as public or
//! the other way round.
//!
//! The key and signature are kept as opaque bytes here; `grid-crypto`
//! decodes and verifies them (`grid_crypto::verify_append`).

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{ProgramId, SectorId};

/// Domain separator of the bytes a writer signs for one append.
pub const APPEND_SIGNING_DOMAIN: &[u8] = b"grid:append:v1";

/// How a channel's entries are stored.
///
/// The mode is fixed when a channel is created and is bound into its sector
/// ids and into every signed append.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ChannelMode {
    /// Ciphertext under a channel key; may carry a shape proof.
    Encrypted = 1,
    /// Plaintext CBOR checked against the program's field schema; never
    /// carries a shape proof.
    Public = 2,
}

impl ChannelMode {
    /// Wire value.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Parse a wire value; `None` for unknown values.
    pub const fn from_u8(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::Encrypted),
            2 => Some(Self::Public),
            _ => None,
        }
    }
}

impl fmt::Display for ChannelMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Encrypted => f.write_str("encrypted"),
            Self::Public => f.write_str("public"),
        }
    }
}

impl Serialize for ChannelMode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(self.as_u8())
    }
}

impl<'de> Deserialize<'de> for ChannelMode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let byte = u8::deserialize(deserializer)?;
        Self::from_u8(byte)
            .ok_or_else(|| serde::de::Error::custom(format!("unknown channel mode {byte}")))
    }
}

/// An append's signed writer record. `grid-crypto` dispatches on the key
/// encoding: legacy tagged ML-DSA key, or a versioned Grid header plus
/// the standalone identity or machine public key. The signature is a ZID
/// tagged signature in both formats.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriterSignature {
    /// Encoded verifying key of the writer.
    #[serde(with = "serde_bytes")]
    pub key: Vec<u8>,
    /// Encoded signature.
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

impl WriterSignature {
    /// Bytes of key plus signature.
    pub fn byte_len(&self) -> usize {
        self.key.len() + self.signature.len()
    }
}

impl fmt::Debug for WriterSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WriterSignature")
            .field("key_len", &self.key.len())
            .field("signature_len", &self.signature.len())
            .finish()
    }
}

/// The bytes a writer signs for one append:
/// `"grid:append:v1" || program_id (32) || mode (1) || u64 BE len ||
/// sector_id || u64 BE len || entry`.
pub fn append_signing_bytes(
    program_id: &ProgramId,
    sector_id: &SectorId,
    mode: ChannelMode,
    entry: &[u8],
) -> Vec<u8> {
    let sid = sector_id.as_bytes();
    let mut out =
        Vec::with_capacity(APPEND_SIGNING_DOMAIN.len() + 32 + 1 + 16 + sid.len() + entry.len());
    out.extend_from_slice(APPEND_SIGNING_DOMAIN);
    out.extend_from_slice(program_id.as_bytes());
    out.push(mode.as_u8());
    out.extend_from_slice(&(sid.len() as u64).to_be_bytes());
    out.extend_from_slice(sid);
    out.extend_from_slice(&(entry.len() as u64).to_be_bytes());
    out.extend_from_slice(entry);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_round_trips_and_rejects_unknown_values() {
        for mode in [ChannelMode::Encrypted, ChannelMode::Public] {
            let bytes = crate::encode_canonical(&mode).expect("encode");
            let back: ChannelMode = crate::decode_canonical(&bytes).expect("decode");
            assert_eq!(back, mode);
        }
        let bad = crate::encode_canonical(&7u8).expect("encode");
        assert!(crate::decode_canonical::<ChannelMode>(&bad).is_err());
    }

    #[test]
    fn signing_bytes_bind_every_input() {
        let pid = ProgramId::from([1; 32]);
        let sid = SectorId::from_bytes(vec![2; 32]);
        let base = append_signing_bytes(&pid, &sid, ChannelMode::Public, b"entry");
        let variants = [
            append_signing_bytes(
                &ProgramId::from([9; 32]),
                &sid,
                ChannelMode::Public,
                b"entry",
            ),
            append_signing_bytes(
                &pid,
                &SectorId::from_bytes(vec![3; 32]),
                ChannelMode::Public,
                b"entry",
            ),
            append_signing_bytes(&pid, &sid, ChannelMode::Encrypted, b"entry"),
            append_signing_bytes(&pid, &sid, ChannelMode::Public, b"entrx"),
        ];
        for v in variants {
            assert_ne!(v, base);
        }
        assert!(base.starts_with(APPEND_SIGNING_DOMAIN));
    }

    #[test]
    fn writer_debug_shows_only_lengths() {
        let w = WriterSignature {
            key: vec![0xAB; 3],
            signature: vec![0xCD; 2],
        };
        let dbg = format!("{w:?}");
        assert!(dbg.contains("key_len: 3") && !dbg.contains("171"));
    }
}
