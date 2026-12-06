#![forbid(unsafe_code)]
#![warn(clippy::too_many_lines)]
//! Zero-knowledge Plonky3 STARK shape proofs for encrypted GRID entries.
//!
//! The statement, for a bucket with `n` blocks and public
//! `(program_id, sector_id, ciphertext_hash)`: there exist a key, a nonce and
//! a well-padded plaintext such that the entry is the Poseidon2 duplex
//! encryption of the plaintext under the key, the nonce and the two ids, and
//! the Poseidon2 hash of `(nonce, ids, ciphertext, tag)` is `ciphertext_hash`.
//!
//! Parameters (`docs/security/pq-hardening-plan.md`, Phase 5 decisions):
//! `p3-uni-stark` 0.8.0 with `HidingFriPcs`, KoalaBear with its quintic
//! extension, Keccak-256, FRI blowup 32, 50 queries, 16 bits of query
//! proof-of-work and 10 on batching: 128 bits of proven security.
//!
//! The GRID-facing API is [`seal_and_prove`], [`open`], [`ciphertext_hash`]
//! and [`StarkShapeVerifier`]. The other modules are the statement itself.

pub mod air;
pub mod cipher;
pub mod config;
pub mod entropy;
mod error;
pub mod params;
pub mod schema;
pub mod security;
mod shape;
pub mod spend;
pub mod trace;
mod verifier;

pub use error::StarkError;
pub use shape::{
    CIPHERTEXT_HASH_LEN, ciphertext_hash, expand_key, open, open_record, parse_blob, seal,
    seal_and_prove, seal_and_prove_record, sector_ids,
};
pub use verifier::StarkShapeVerifier;
