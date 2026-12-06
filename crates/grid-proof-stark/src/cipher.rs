//! Native Poseidon2 duplex cipher, ciphertext hash and padding codec.
//!
//! The functions that produce permutation inputs ([`encryption_inputs`] and
//! [`hash_inputs`]) are the single source of truth: encryption, the zode-side
//! hash and the STARK trace all call them.
//!
//! Cipher (duplex, rate 12, capacity 12):
//! `s = [key(12) | nonce(8), DOMAIN_ENC, n, VERSION, 0]`, then `P`,
//! `rate += program`, `P`, `rate += sector`, `P`, and per block
//! `ct = rate + pt; rate = ct; P`. The tag is the rate after the last block.
//!
//! Hash (sponge, rate 12, capacity 12):
//! `s = [nonce(8), 0(4) | DOMAIN_HASH, n, VERSION, 0(9)]`, then `P`, and
//! `rate += x; P` for `x` in program, sector, every ciphertext block and the
//! tag. The digest is the final rate.

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::{Poseidon2KoalaBear, default_koalabear_poseidon2_24};
use p3_symmetric::Permutation;
use rand::RngExt;
use subtle::ConstantTimeEq;

use crate::StarkError;
use crate::params::*;

/// One Poseidon2 state.
pub type State = [Val; WIDTH];

/// The library's published Poseidon2-KoalaBear width-24 permutation.
pub fn permutation() -> Poseidon2KoalaBear<WIDTH> {
    default_koalabear_poseidon2_24()
}

/// Secret sector key, as field elements.
#[derive(Clone, PartialEq, Eq)]
pub struct Key(pub [Val; KEY_ELEMS]);

impl core::fmt::Debug for Key {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Key([REDACTED])")
    }
}

/// Per-message nonce. Public: it is part of the blob.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Nonce(pub [Val; NONCE_ELEMS]);

impl Key {
    /// A uniformly random key.
    pub fn random<R: RngExt>(rng: &mut R) -> Self {
        Self(core::array::from_fn(|_| rng.random()))
    }
}

impl Nonce {
    /// A uniformly random nonce.
    pub fn random<R: RngExt>(rng: &mut R) -> Self {
        Self(core::array::from_fn(|_| rng.random()))
    }
}

/// Program id and sector id, the public context every proof is bound to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SectorIds {
    pub program: [Val; ID_ELEMS],
    pub sector: [Val; ID_ELEMS],
}

impl SectorIds {
    /// Pack two 32-byte ids, 3 bytes per element.
    pub fn from_bytes(program: &[u8; 32], sector: &[u8; 32]) -> Self {
        Self {
            program: pack_id(program),
            sector: pack_id(sector),
        }
    }

    /// The STARK public values for these ids and a ciphertext hash.
    pub fn public_values(&self, digest: &[Val; DIGEST_ELEMS]) -> Vec<Val> {
        let mut out = Vec::with_capacity(NUM_PUBLIC_VALUES);
        out.extend_from_slice(&self.program);
        out.extend_from_slice(&self.sector);
        out.extend_from_slice(digest);
        out
    }
}

/// Encrypted message: what travels and is stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sealed {
    pub nonce: Nonce,
    pub ciphertext: Vec<Val>,
    pub tag: [Val; TAG_ELEMS],
}

/// Everything the encryption duplex produced.
pub struct Encryption {
    /// Permutation inputs, one per row: init, aad0, aad1, then one per block.
    pub inputs: Vec<State>,
    pub ciphertext: Vec<Val>,
    pub tag: [Val; TAG_ELEMS],
}

fn pack_id(id: &[u8; 32]) -> [Val; ID_ELEMS] {
    let mut out = [Val::ZERO; ID_ELEMS];
    for (slot, chunk) in out.iter_mut().zip(id.chunks(BYTES_PER_ELEM)) {
        *slot = pack_chunk(chunk);
    }
    out
}

fn pack_chunk(chunk: &[u8]) -> Val {
    let value = chunk
        .iter()
        .enumerate()
        .fold(0u32, |acc, (i, b)| acc | (u32::from(*b) << (8 * i)));
    Val::from_u32(value)
}

fn absorb(state: &mut State, block: &[Val]) {
    for (s, x) in state.iter_mut().zip(block) {
        *s += *x;
    }
}

fn blocks_elem(n: usize) -> Val {
    Val::from_usize(n)
}

/// The cipher's initial state.
pub fn encryption_iv(key: &Key, nonce: &Nonce, blocks: usize) -> State {
    let mut s = [Val::ZERO; WIDTH];
    s[..KEY_ELEMS].copy_from_slice(&key.0);
    s[KEY_ELEMS..KEY_ELEMS + NONCE_ELEMS].copy_from_slice(&nonce.0);
    s[20] = Val::from_u32(DOMAIN_ENC);
    s[21] = blocks_elem(blocks);
    s[22] = Val::from_u32(VERSION);
    s
}

/// The hash's initial state.
pub fn hash_iv(nonce: &Nonce, blocks: usize) -> State {
    let mut s = [Val::ZERO; WIDTH];
    s[..NONCE_ELEMS].copy_from_slice(&nonce.0);
    s[RATE] = Val::from_u32(DOMAIN_HASH);
    s[RATE + 1] = blocks_elem(blocks);
    s[RATE + 2] = Val::from_u32(VERSION);
    s
}

/// Run the cipher duplex over plaintext elements (a multiple of `RATE`).
pub fn encryption_inputs(key: &Key, nonce: &Nonce, ids: &SectorIds, pt: &[Val]) -> Encryption {
    let perm = permutation();
    let blocks = pt.len() / RATE;
    let mut inputs = Vec::with_capacity(HEADER_ROWS + blocks);
    let mut state = encryption_iv(key, nonce, blocks);
    inputs.push(state);
    for aad in [&ids.program[..], &ids.sector[..]] {
        perm.permute_mut(&mut state);
        absorb(&mut state, aad);
        inputs.push(state);
    }
    let mut ciphertext = Vec::with_capacity(pt.len());
    for block in pt.chunks(RATE) {
        perm.permute_mut(&mut state);
        absorb(&mut state, block);
        ciphertext.extend_from_slice(&state[..RATE]);
        inputs.push(state);
    }
    perm.permute_mut(&mut state);
    let mut tag = [Val::ZERO; TAG_ELEMS];
    tag.copy_from_slice(&state[..TAG_ELEMS]);
    Encryption {
        inputs,
        ciphertext,
        tag,
    }
}

/// Run the ciphertext hash; returns the permutation inputs and the digest.
pub fn hash_inputs(sealed: &Sealed, ids: &SectorIds) -> (Vec<State>, [Val; DIGEST_ELEMS]) {
    let perm = permutation();
    let blocks = sealed.ciphertext.len() / RATE;
    let mut inputs = Vec::with_capacity(HEADER_ROWS + blocks + 1);
    let mut state = hash_iv(&sealed.nonce, blocks);
    inputs.push(state);
    let absorbed = [&ids.program[..], &ids.sector[..]]
        .into_iter()
        .chain(sealed.ciphertext.chunks(RATE))
        .chain([&sealed.tag[..]]);
    for block in absorbed {
        perm.permute_mut(&mut state);
        absorb(&mut state, block);
        inputs.push(state);
    }
    perm.permute_mut(&mut state);
    let mut digest = [Val::ZERO; DIGEST_ELEMS];
    digest.copy_from_slice(&state[..DIGEST_ELEMS]);
    (inputs, digest)
}

/// The ciphertext hash a zode computes from the blob and the public ids.
pub fn ciphertext_hash(sealed: &Sealed, ids: &SectorIds) -> [Val; DIGEST_ELEMS] {
    hash_inputs(sealed, ids).1
}

/// Encrypt `content` padded to `bucket`.
pub fn encrypt(
    key: &Key,
    nonce: &Nonce,
    ids: &SectorIds,
    bucket: Bucket,
    content: &[u8],
) -> Result<Sealed, StarkError> {
    let pt = encode_plaintext(content, bucket)?;
    let enc = encryption_inputs(key, nonce, ids, &pt);
    Ok(Sealed {
        nonce: *nonce,
        ciphertext: enc.ciphertext,
        tag: enc.tag,
    })
}

/// Decrypt and authenticate a sealed message, then strip the padding.
pub fn decrypt(
    key: &Key,
    sealed: &Sealed,
    ids: &SectorIds,
    bucket: Bucket,
) -> Result<Vec<u8>, StarkError> {
    if sealed.ciphertext.len() != bucket.plaintext_elems() {
        return Err(StarkError::MalformedPadding("ciphertext length"));
    }
    let perm = permutation();
    let mut state = encryption_iv(key, &sealed.nonce, bucket.blocks());
    for aad in [&ids.program[..], &ids.sector[..]] {
        perm.permute_mut(&mut state);
        absorb(&mut state, aad);
    }
    let mut pt = Vec::with_capacity(sealed.ciphertext.len());
    for block in sealed.ciphertext.chunks(RATE) {
        perm.permute_mut(&mut state);
        for (s, c) in state.iter_mut().zip(block) {
            pt.push(*c - *s);
            *s = *c;
        }
    }
    perm.permute_mut(&mut state);
    if !elements_equal(&state[..TAG_ELEMS], &sealed.tag) {
        return Err(StarkError::TagMismatch);
    }
    decode_plaintext(&pt, bucket)
}

/// Constant-time equality of two element slices of the same length.
fn elements_equal(a: &[Val], b: &[Val]) -> bool {
    let a = elements_to_bytes(a);
    let b = elements_to_bytes(b);
    a.ct_eq(&b).into()
}

/// Elements as 4 little-endian bytes each.
pub fn elements_to_bytes(elems: &[Val]) -> Vec<u8> {
    elems
        .iter()
        .flat_map(|e| e.as_canonical_u32().to_le_bytes())
        .collect()
}

/// Pad `content` into `bucket.plaintext_elems()` elements:
/// `[len, 3 bytes, 3 bytes, ..., 0, 0, ...]`.
pub fn encode_plaintext(content: &[u8], bucket: Bucket) -> Result<Vec<Val>, StarkError> {
    let max = bucket.capacity_bytes();
    if content.len() > max {
        return Err(StarkError::ContentTooLarge {
            len: content.len(),
            max,
        });
    }
    let mut out = Vec::with_capacity(bucket.plaintext_elems());
    out.push(Val::from_usize(content.len()));
    out.extend(content.chunks(BYTES_PER_ELEM).map(pack_chunk));
    out.resize(bucket.plaintext_elems(), Val::ZERO);
    Ok(out)
}

/// Inverse of [`encode_plaintext`]; rejects every non-canonical encoding.
pub fn decode_plaintext(elems: &[Val], bucket: Bucket) -> Result<Vec<u8>, StarkError> {
    if elems.len() != bucket.plaintext_elems() {
        return Err(StarkError::MalformedPadding("element count"));
    }
    let len = elems[0].as_canonical_u32() as usize;
    if len > bucket.capacity_bytes() {
        return Err(StarkError::MalformedPadding("length exceeds capacity"));
    }
    let used = len.div_ceil(BYTES_PER_ELEM);
    let mut bytes = Vec::with_capacity(used * BYTES_PER_ELEM);
    for e in &elems[1..=used] {
        let v = e.as_canonical_u32();
        if v >= 1 << 24 {
            return Err(StarkError::MalformedPadding("content element over 24 bits"));
        }
        bytes.extend_from_slice(&v.to_le_bytes()[..BYTES_PER_ELEM]);
    }
    if bytes[len..].iter().any(|b| *b != 0) || elems[used + 1..].iter().any(|e| *e != Val::ZERO) {
        return Err(StarkError::MalformedPadding("non-zero padding"));
    }
    bytes.truncate(len);
    Ok(bytes)
}

impl Sealed {
    /// Serialized size for a bucket: 4 bytes per element.
    pub const fn blob_len(bucket: Bucket) -> usize {
        bucket.blob_len()
    }

    /// `nonce || ciphertext || tag`, each element as 4 little-endian bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = elements_to_bytes(&self.nonce.0);
        out.extend(elements_to_bytes(&self.ciphertext));
        out.extend(elements_to_bytes(&self.tag));
        out
    }

    /// Parse a blob, rejecting non-canonical elements.
    pub fn from_bytes(bytes: &[u8], bucket: Bucket) -> Result<Self, StarkError> {
        let expected = Self::blob_len(bucket);
        if bytes.len() != expected {
            return Err(StarkError::BlobLength {
                len: bytes.len(),
                expected,
            });
        }
        let elems = bytes
            .as_chunks::<4>()
            .0
            .iter()
            .enumerate()
            .map(|(index, c)| {
                let v = u32::from_le_bytes(*c);
                (v < Val::ORDER_U32)
                    .then(|| Val::from_u32(v))
                    .ok_or(StarkError::NonCanonical { index })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let (nonce, rest) = elems.split_at(NONCE_ELEMS);
        let (ciphertext, tag) = rest.split_at(bucket.plaintext_elems());
        Ok(Self {
            nonce: Nonce(core::array::from_fn(|i| nonce[i])),
            ciphertext: ciphertext.to_vec(),
            tag: core::array::from_fn(|i| tag[i]),
        })
    }
}

#[cfg(test)]
#[path = "cipher_tests.rs"]
mod tests;
