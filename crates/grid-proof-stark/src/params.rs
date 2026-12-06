//! Fixed parameters of the shape statement: field, sponge geometry, buckets
//! and domain tags.

use p3_koala_bear::KoalaBear;

/// The STARK base field: KoalaBear, `p = 2^31 - 2^24 + 1`, S-box `x^3`.
pub type Val = KoalaBear;

/// Poseidon2 width used for both the cipher duplex and the ciphertext hash.
pub const WIDTH: usize = 24;
/// Rate of both sponges, in field elements.
pub const RATE: usize = 12;
/// Capacity of both sponges (12 elements, about 372 bits).
pub const CAPACITY: usize = WIDTH - RATE;

/// Secret key length in field elements (about 372 bits of key space).
pub const KEY_ELEMS: usize = 12;
/// Nonce length in field elements (about 248 bits).
pub const NONCE_ELEMS: usize = 8;
/// A 32-byte id (program or sector) packed 3 bytes per element.
pub const ID_ELEMS: usize = 11;
/// Digest length of the ciphertext hash in field elements.
pub const DIGEST_ELEMS: usize = 12;
/// Tag length in field elements (the duplex rate after the last block).
pub const TAG_ELEMS: usize = RATE;
/// Plaintext bytes carried by one field element (24 bits, always canonical).
pub const BYTES_PER_ELEM: usize = 3;

/// Public values: `program[11] || sector[11] || ciphertext_hash[12]`.
pub const NUM_PUBLIC_VALUES: usize = 2 * ID_ELEMS + DIGEST_ELEMS;
/// Offset of the program id in the public values.
pub const PUB_PROGRAM: usize = 0;
/// Offset of the sector id in the public values.
pub const PUB_SECTOR: usize = ID_ELEMS;
/// Offset of the ciphertext hash in the public values.
pub const PUB_DIGEST: usize = 2 * ID_ELEMS;

/// Domain tag of the cipher duplex ("ENC").
pub const DOMAIN_ENC: u32 = 0x00_454e43;
/// Domain tag of the ciphertext hash ("HSH").
pub const DOMAIN_HASH: u32 = 0x00_485348;
/// Version of the cipher, hash and AIR; bumping it changes every IV.
pub const VERSION: u32 = 1;

/// Rows before the first data block: init, aad0 (program), aad1 (sector).
pub const HEADER_ROWS: usize = 3;

/// A plaintext size bucket. The block count is fixed per bucket so the AIR,
/// and hence the verifier, depends only on the bucket.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Bucket {
    /// About 1 KB of content.
    OneK,
    /// About 4 KB of content.
    FourK,
}

impl Bucket {
    /// Both buckets, smallest first.
    pub const ALL: [Self; 2] = [Self::OneK, Self::FourK];

    /// Number of 12-element duplex blocks.
    pub const fn blocks(self) -> usize {
        match self {
            Self::OneK => 29,
            Self::FourK => 114,
        }
    }

    /// Plaintext elements, including the length header.
    pub const fn plaintext_elems(self) -> usize {
        self.blocks() * RATE
    }

    /// Largest content length in bytes (one element is the length header).
    pub const fn capacity_bytes(self) -> usize {
        (self.plaintext_elems() - 1) * BYTES_PER_ELEM
    }

    /// Rows the statement uses: header rows, one per block, and the final row.
    pub const fn used_rows(self) -> usize {
        HEADER_ROWS + self.blocks() + 1
    }

    /// Nominal size carried in `ShapeProof::size_bucket`.
    pub const fn nominal(self) -> u32 {
        match self {
            Self::OneK => 1024,
            Self::FourK => 4096,
        }
    }

    /// Size of a sealed blob: nonce, ciphertext and tag, 4 bytes per element.
    pub const fn blob_len(self) -> usize {
        4 * (NONCE_ELEMS + self.plaintext_elems() + TAG_ELEMS)
    }

    /// The bucket whose blobs are `len` bytes long.
    pub fn for_blob_len(len: usize) -> Option<Self> {
        Self::ALL.into_iter().find(|b| b.blob_len() == len)
    }

    /// The smallest bucket that holds `len` bytes of content.
    pub fn for_content_len(len: usize) -> Option<Self> {
        Self::ALL.into_iter().find(|b| len <= b.capacity_bytes())
    }
}
