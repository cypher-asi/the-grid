#![forbid(unsafe_code)]
//! Grid client SDK — identity, connect, encrypt, sign, sector operations.
//!
//! Wraps `zid`, `grid-net`, `grid-crypto`, and program crates
//! into a unified client API. Does **not** use RocksDB.
//!
//! # Quick start
//!
//! ```rust,no_run
//! # async fn example() -> Result<(), grid_sdk::SdkError> {
//! use grid_sdk::{SdkConfig, Client};
//!
//! let client = Client::connect(&SdkConfig::default()).await?;
//! // ... generate keys, encrypt, sector_store, sector_fetch ...
//! # Ok(())
//! # }
//! ```

mod client;
mod error;
mod helpers;
mod identity;
pub mod sector;

pub use client::{Client, SdkConfig};
pub use error::SdkError;
pub use grid_core::{ChannelMode, WriterSignature};
pub use grid_crypto::AppendSigner;
pub use helpers::{
    interlink_descriptor, interlink_descriptor_v2, zid_descriptor, zid_descriptor_v2,
};
pub use identity::{
    derive_machine_keypair_from_shares, generate_identity, sign_with_shares, verify_shares,
    IdentityBundle, IdentityInfo,
};
pub use sector::{
    first_channel_key_creator, interlink_seal_and_prove, latest_channel_key_record,
    latest_channel_key_record_by, sector_append_encrypted, sector_append_public, sector_decrypt,
    sector_decrypt_and_verify, sector_encrypt, sector_encrypt_and_prove, sector_log_length,
    sector_open_stark, sector_read_log, sector_seal, sector_seal_and_prove, sector_verify_public,
    verify_writer, SectorCiphertext, SignatureStatus,
};

// Re-export frequently used types so callers don't need extra deps.
pub use grid_core::program_topic;
pub use grid_core::{
    CborType, Cid, FieldDef, FieldSchema, ProgramId, ProofSystem, SectorId, ShapeProof,
};
pub use grid_crypto::{
    decrypt_sector, encrypt_sector, pad_to_bucket, unpad_from_bucket, SectorKey,
};
pub use grid_programs_interlink::{
    add_members, create_channel_key, open_channel_key, read_machine_public_key,
    sector_id_for_channel_keys, ChannelId, ChannelKeyError, ChannelKeyRecord, InterlinkDescriptor,
    ZMessage,
};
pub use grid_programs_zid::{ZidDescriptor, ZidMessage};
pub use grid_proof_stark::StarkError;
pub use zid::{
    Fingerprint, IdentityId, IdentitySigningKey, IdentityVerifyingKey, MachineId,
    MachineKeyCapabilities, MachineKeyPair, MachinePublicKey, ShamirShare, Signature,
    SigningContext, SigningRole,
};
