//! Channel modes and writer signatures for sector appends.
//!
//! Every append, direct or gossiped, names its [`ChannelMode`] and carries a
//! [`WriterSignature`]: an ML-DSA-87 signature by the writer over
//! [`append_signing_bytes`]. This module only defines the wire types and the
//! signed byte string; signing and verification live in `grid-crypto`
//! (`grid_crypto::sign_append` / `grid_crypto::verify_append`).

use std::fmt;

use serde::{de, Deserialize, Deserializer, Serialize, Serializer};

use crate::{ProgramId, SectorId};

/// Domain separator that starts every append signing string.
pub const APPEND_SIGNING_DOMAIN: &[u8] = b"grid:append:v1";

/// How a channel's entries are stored.
///
/// Serialized as its `u8` value. Decoding is strict: any other value is an
/// error.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChannelMode {
    /// Ciphertext under the channel key; checked with the program's shape
    /// proof when the program requires one.
    Encrypted = 1,
    /// Plaintext canonical CBOR, readable by anyone; checked against the
    /// program's field schema and never carries a shape proof.
    Public = 2,
}

impl ChannelMode {
    /// The wire byte of this mode.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Parse a wire byte; `None` for an unknown mode.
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
        Self::from_u8(byte).ok_or_else(|| de::Error::custom(format!("unknown channel mode {byte}")))
    }
}

/// The writer's ML-DSA-87 signature over [`append_signing_bytes`].
///
/// Both fields are opaque bytes here; `grid-crypto` decodes them strictly.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriterSignature {
    /// Encoded `zid::IdentityVerifyingKey`: algorithm byte || ML-DSA-87
    /// verifying key (2,593 bytes).
    #[serde(with = "serde_bytes")]
    pub key: Vec<u8>,
    /// Encoded `zid::Signature`: algorithm byte || ML-DSA-87 signature.
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

impl WriterSignature {
    /// Bytes this signature takes in storage and quota accounting.
    pub fn byte_len(&self) -> usize {
        self.key.len() + self.signature.len()
    }
}

/// Lengths only: the full key and signature are 7 KB of noise in logs.
impl fmt::Debug for WriterSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WriterSignature")
            .field("key_len", &self.key.len())
            .field("signature_len", &self.signature.len())
            .finish()
    }
}

/// The byte string a writer signs for one append:
///
/// `"grid:append:v1" || program_id (32) || mode (1) ||
///  u64 BE len || sector_id || u64 BE len || entry`.
///
/// Binding the program, the sector, the mode and the entry means a
/// signature cannot be replayed onto another program, sector or mode, or
/// next to another entry.
pub fn append_signing_bytes(
    program_id: &ProgramId,
    sector_id: &SectorId,
    mode: ChannelMode,
    entry: &[u8],
) -> Vec<u8> {
    let sector = sector_id.as_bytes();
    let mut out = Vec::with_capacity(
        APPEND_SIGNING_DOMAIN.len() + 32 + 1 + 8 + sector.len() + 8 + entry.len(),
    );
    out.extend_from_slice(APPEND_SIGNING_DOMAIN);
    out.extend_from_slice(program_id.as_bytes());
    out.push(mode.as_u8());
    out.extend_from_slice(&(sector.len() as u64).to_be_bytes());
    out.extend_from_slice(sector);
    out.extend_from_slice(&(entry.len() as u64).to_be_bytes());
    out.extend_from_slice(entry);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{decode_canonical, encode_canonical};

    #[test]
    fn channel_mode_round_trips_as_its_byte() {
        for (mode, byte) in [(ChannelMode::Encrypted, 1u8), (ChannelMode::Public, 2u8)] {
            let bytes = encode_canonical(&mode).expect("encode");
            assert_eq!(bytes, encode_canonical(&byte).expect("encode u8"));
            assert_eq!(
                decode_canonical::<ChannelMode>(&bytes).expect("decode"),
                mode
            );
        }
    }

    #[test]
    fn channel_mode_rejects_unknown_values() {
        for byte in [0u8, 3, 255] {
            let bytes = encode_canonical(&byte).expect("encode");
            assert!(decode_canonical::<ChannelMode>(&bytes).is_err(), "{byte}");
        }
        let text = encode_canonical(&"Public").expect("encode");
        assert!(decode_canonical::<ChannelMode>(&text).is_err());
    }

    #[test]
    fn writer_signature_round_trips() {
        let writer = WriterSignature {
            key: vec![1; 10],
            signature: vec![2; 20],
        };
        let bytes = encode_canonical(&writer).expect("encode");
        assert_eq!(
            decode_canonical::<WriterSignature>(&bytes).expect("decode"),
            writer
        );
        assert_eq!(writer.byte_len(), 30);
    }

    #[test]
    fn signing_bytes_layout() {
        let pid = ProgramId::from([7u8; 32]);
        let sid = SectorId::from_bytes(vec![9u8; 3]);
        let bytes = append_signing_bytes(&pid, &sid, ChannelMode::Public, b"ab");
        let mut expected = b"grid:append:v1".to_vec();
        expected.extend_from_slice(&[7u8; 32]);
        expected.push(2);
        expected.extend_from_slice(&3u64.to_be_bytes());
        expected.extend_from_slice(&[9u8; 3]);
        expected.extend_from_slice(&2u64.to_be_bytes());
        expected.extend_from_slice(b"ab");
        assert_eq!(bytes, expected);
    }

    #[test]
    fn signing_bytes_differ_by_every_input() {
        let pid = ProgramId::from([1u8; 32]);
        let sid = SectorId::from_bytes(vec![2u8; 32]);
        let base = append_signing_bytes(&pid, &sid, ChannelMode::Encrypted, b"x");
        let variants = [
            append_signing_bytes(
                &ProgramId::from([3u8; 32]),
                &sid,
                ChannelMode::Encrypted,
                b"x",
            ),
            append_signing_bytes(
                &pid,
                &SectorId::from_bytes(vec![4u8; 32]),
                ChannelMode::Encrypted,
                b"x",
            ),
            append_signing_bytes(&pid, &sid, ChannelMode::Public, b"x"),
            append_signing_bytes(&pid, &sid, ChannelMode::Encrypted, b"y"),
        ];
        for variant in variants {
            assert_ne!(variant, base);
        }
    }
}
