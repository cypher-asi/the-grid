#![forbid(unsafe_code)]

mod derive;
mod encrypt;
mod error;
mod padding;
mod poseidon;
mod sector_key;
mod wrap;
mod writer;

pub use derive::derive_sector_id;
pub use encrypt::{decrypt_sector, encrypt_sector};
pub use error::CryptoError;
pub use padding::{pad_to_bucket, unpad_from_bucket};
pub use poseidon::{
    poseidon_ciphertext_hash, poseidon_decrypt, poseidon_decrypt_sector, poseidon_encrypt,
    poseidon_encrypt_sector, poseidon_hash,
};
pub use sector_key::SectorKey;
pub use wrap::{unwrap_sector_key, wrap_sector_key, KeyEnvelopeEntry, ENVELOPE_SUITE_V2};
pub use writer::{sign_append, verify_append, AppendSigner};

#[cfg(test)]
mod tests;
