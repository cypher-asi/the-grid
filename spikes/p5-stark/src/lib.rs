#![forbid(unsafe_code)]
#![warn(clippy::too_many_lines)]
//! Phase 5 spike: a zero-knowledge Plonky3 STARK for the GRID shape statement.
//!
//! The statement, for a bucket with `n` blocks and public
//! `(program_id, sector_id, ciphertext_hash)`: there exist a key, a nonce and
//! a well-padded plaintext such that the ciphertext is the Poseidon2 duplex
//! encryption of the plaintext under the key, the nonce and the two ids, and
//! the Poseidon2 hash of `(nonce, ids, ciphertext, tag)` is `ciphertext_hash`.
//!
//! See `docs/security/p5-stark-spike.md` for the findings.

pub mod air;
pub mod bench;
pub mod cipher;
pub mod config;
pub mod entropy;
mod error;
pub mod params;
pub mod security;
pub mod trace;

pub use error::SpikeError;
