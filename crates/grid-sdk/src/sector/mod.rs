//! Sector operations: encrypt, decrypt, sign, append and read.
//!
//! # Invariant: the SDK never sends plaintext as an encrypted append
//!
//! Every append names its [`ChannelMode`] and carries a writer signature
//! over `(program_id, sector_id, mode, entry)` (see
//! [`grid_core::append_signing_bytes`]). The two modes have separate entry
//! points so a caller cannot label plaintext as ciphertext:
//!
//! - [`sector_append_encrypted`] takes a [`SectorCiphertext`], which only
//!   [`sector_encrypt`] and [`sector_encrypt_and_prove`] can make. It is sent
//!   as [`ChannelMode::Encrypted`].
//! - [`sector_append_public`] takes plaintext canonical CBOR and sends it as
//!   [`ChannelMode::Public`], with no shape proof.
//!
//! Readers get the writers next to the entries from [`sector_read_log`] and
//! check them with [`sector_decrypt_and_verify`] or [`sector_verify_public`].
//!
//! Encrypted Interlink channels publish their keys as public
//! [`ChannelKeyRecord`](grid_programs_interlink::ChannelKeyRecord) entries;
//! see [`channel`] for publishing them and choosing the one to trust.

mod append;
pub mod channel;
mod verify;

use grid_core::{
    FieldSchema, ProgramId, SectorId, SectorLogLengthRequest, SectorLogLengthResponse,
    SectorReadLogRequest, SectorReadLogResponse, SectorRequest, SectorResponse, ShapeProof,
};
use grid_crypto::{pad_to_bucket, unpad_from_bucket, SectorKey};
use grid_proof_groth16::Groth16ShapeProver;

use crate::client::{Client, PendingRequest};
use crate::error::SdkError;

pub use append::{
    encrypted_append_request, public_append_request, sector_append_encrypted, sector_append_public,
    sign_encrypted_entry,
};
pub use channel::{
    channel_key_record_request, latest_channel_key_record, latest_channel_key_record_in_log,
    publish_channel_key_record, read_channel_key_record,
};
pub use grid_core::{ChannelMode, WriterSignature};
pub use grid_crypto::{derive_sector_id, AppendSigner, CryptoError};
pub use verify::{sector_decrypt_and_verify, sector_verify_public, verify_writer, SignatureStatus};

/// Sector ciphertext produced by this SDK's encryption functions.
///
/// The constructor is private: holding a `SectorCiphertext` means the bytes
/// came out of [`sector_encrypt`] or [`sector_encrypt_and_prove`], so
/// [`sector_append_encrypted`] cannot be handed plaintext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectorCiphertext(Vec<u8>);

impl SectorCiphertext {
    /// The ciphertext bytes, as stored in the sector log.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Take the ciphertext bytes.
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

/// Encrypt plaintext for sector storage: pad → build AAD → encrypt.
/// Uses the legacy XChaCha20-Poly1305 path (for proof_system=None).
pub fn sector_encrypt(
    plaintext: &[u8],
    sector_key: &SectorKey,
    program_id: &ProgramId,
    sector_id: &SectorId,
) -> Result<SectorCiphertext, SdkError> {
    let padded = pad_to_bucket(plaintext);
    let aad = build_sector_aad(program_id, sector_id);
    let ciphertext =
        grid_crypto::encrypt_sector(&padded, sector_key, &aad).map_err(SdkError::Crypto)?;
    Ok(SectorCiphertext(ciphertext))
}

/// Decrypt ciphertext from sector storage: decrypt → unpad.
/// Uses the legacy XChaCha20-Poly1305 path (for proof_system=None).
pub fn sector_decrypt(
    ciphertext: &[u8],
    sector_key: &SectorKey,
    program_id: &ProgramId,
    sector_id: &SectorId,
) -> Result<Vec<u8>, SdkError> {
    let aad = build_sector_aad(program_id, sector_id);
    let padded =
        grid_crypto::decrypt_sector(ciphertext, sector_key, &aad).map_err(SdkError::Crypto)?;
    let plaintext = unpad_from_bucket(&padded).map_err(SdkError::Crypto)?;
    Ok(plaintext)
}

/// Encrypt with Poseidon sponge AND generate a Groth16 shape proof.
///
/// `plaintext_cbor` is the message encoded to canonical CBOR.
pub fn sector_encrypt_and_prove(
    plaintext_cbor: &[u8],
    sector_key: &SectorKey,
    program_id: &ProgramId,
    sector_id: &SectorId,
    prover: &Groth16ShapeProver,
    schema: &FieldSchema,
) -> Result<(SectorCiphertext, ShapeProof), SdkError> {
    let padded = pad_to_bucket(plaintext_cbor);
    let (ciphertext, proof) = prover
        .encrypt_and_prove(&padded, sector_key, program_id, sector_id, schema)
        .map_err(SdkError::Proof)?;
    Ok((SectorCiphertext(ciphertext), proof))
}

/// Decrypt Poseidon sponge ciphertext.
pub fn sector_decrypt_poseidon(
    ciphertext: &[u8],
    sector_key: &SectorKey,
    program_id: &ProgramId,
    sector_id: &SectorId,
) -> Result<Vec<u8>, SdkError> {
    let aad = build_sector_aad(program_id, sector_id);
    let padded = grid_crypto::poseidon_decrypt_sector(ciphertext, sector_key, &aad)
        .map_err(SdkError::Crypto)?;
    let plaintext = unpad_from_bucket(&padded).map_err(SdkError::Crypto)?;
    Ok(plaintext)
}

/// Read log entries from a sector via a connected Zode.
///
/// The response carries `writers` parallel to `entries` (empty when no
/// entry has one); pass each entry's writer to
/// [`sector_decrypt_and_verify`] or [`sector_verify_public`].
pub async fn sector_read_log(
    client: &Client,
    program_id: &ProgramId,
    sector_id: &SectorId,
    from_index: u64,
    max_entries: u32,
) -> Result<SectorReadLogResponse, SdkError> {
    let request = SectorRequest::ReadLog(SectorReadLogRequest {
        program_id: *program_id,
        sector_id: sector_id.clone(),
        from_index,
        max_entries,
    });

    match send_sector_request(client, &request).await? {
        SectorResponse::ReadLog(r) => Ok(r),
        _ => Err(unexpected_response()),
    }
}

/// Query the length of a sector log via a connected Zode.
pub async fn sector_log_length(
    client: &Client,
    program_id: &ProgramId,
    sector_id: &SectorId,
) -> Result<SectorLogLengthResponse, SdkError> {
    let request = SectorRequest::LogLength(SectorLogLengthRequest {
        program_id: *program_id,
        sector_id: sector_id.clone(),
    });

    match send_sector_request(client, &request).await? {
        SectorResponse::LogLength(r) => Ok(r),
        _ => Err(unexpected_response()),
    }
}

fn unexpected_response() -> SdkError {
    SdkError::Other("unexpected sector response variant".into())
}

async fn send_sector_request(
    client: &Client,
    request: &SectorRequest,
) -> Result<SectorResponse, SdkError> {
    let peers = client.connected_peers().await;
    let Some(peer) = peers.first().copied() else {
        return Err(SdkError::NoPeers);
    };

    let (tx, rx) = tokio::sync::oneshot::channel();
    let request_id = {
        let mut net = client.network.lock().await;
        net.send_sector_request(&peer, request.clone())
    };
    {
        let mut pending = client.pending.lock().await;
        pending.insert(request_id, PendingRequest::Sector(tx));
    }

    match tokio::time::timeout(std::time::Duration::from_secs(30), rx).await {
        Ok(Ok(resp)) => Ok(resp),
        Ok(Err(_)) => Err(SdkError::Other("sector response channel dropped".into())),
        Err(_) => Err(SdkError::Timeout(
            "sector request timed out after 30s".into(),
        )),
    }
}

fn build_sector_aad(program_id: &ProgramId, sector_id: &SectorId) -> Vec<u8> {
    let mut aad = Vec::with_capacity(program_id.as_bytes().len() + sector_id.as_bytes().len());
    aad.extend_from_slice(program_id.as_bytes());
    aad.extend_from_slice(sector_id.as_bytes());
    aad
}

#[cfg(test)]
mod test_support;
