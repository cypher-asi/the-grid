//! Building, storing, gossiping and decoding Interlink entries in both
//! channel modes.
//!
//! - Public channels: the entry is the canonical CBOR of a [`ZMessage`],
//!   with no shape proof.
//! - Encrypted channels: the entry is the message sealed under the channel
//!   key in the Interlink fixed layout, with the STARK shape proof Interlink
//!   v2 zodes require.
//! - Key records ([`ChannelKeyRecord`]) are public entries in the
//!   channel's key sector.
//!
//! Every entry carries an ML-DSA-87 writer signature made with the user's
//! SIGN machine key, and every displayed message shows whether that writer
//! is the message's claimed sender.

use std::sync::Arc;

use grid_core::{
    ChannelMode, GossipSectorAppend, ProgramId, SectorId, ShapeProof, WriterSignature,
};
use grid_crypto::SectorKey;
use grid_programs_interlink::interlink::{ChannelId, ZMessage};
use grid_programs_interlink::{sector_id_for_channel_keys, ChannelKeyRecord};
use grid_storage::{RocksStorage, SectorStore};
use zid::MachineKeyPair;

use crate::interlink_auth::{decode_writer, message_status};
use crate::state::{DisplayMessage, SignatureStatus};

/// How a channel's entries are read.
#[derive(Clone)]
pub(crate) enum EntryCodec {
    /// Plaintext signed messages.
    Public,
    /// Messages sealed under this channel key.
    Encrypted(Arc<SectorKey>),
}

impl EntryCodec {
    pub(crate) fn mode(&self) -> ChannelMode {
        match self {
            Self::Public => ChannelMode::Public,
            Self::Encrypted(_) => ChannelMode::Encrypted,
        }
    }
}

/// A signed entry ready to be stored and gossiped.
pub(crate) struct SignedEntry {
    pub mode: ChannelMode,
    pub entry: Vec<u8>,
    pub writer: WriterSignature,
    pub shape_proof: Option<ShapeProof>,
}

/// A new message on `channel_id`, stamped now.
pub(crate) fn new_message(
    sender: &zid::MachinePublicKey,
    mode: ChannelMode,
    channel_id: &ChannelId,
    content: String,
) -> ZMessage {
    // The encrypted fixed layout has room only for the historical v2 DID.
    let sender = match mode {
        ChannelMode::Public => sender.fingerprint(),
        ChannelMode::Encrypted => sender.fingerprint_v2(),
    };
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    ZMessage {
        sender_did: sender.to_did(),
        channel_id: channel_id.clone(),
        content,
        timestamp_ms: u64::try_from(now_ms).unwrap_or(u64::MAX),
    }
}

fn sign(
    signer: &MachineKeyPair,
    program_id: &ProgramId,
    sector_id: &SectorId,
    mode: ChannelMode,
    entry: Vec<u8>,
    shape_proof: Option<ShapeProof>,
) -> Result<SignedEntry, String> {
    let writer = grid_crypto::sign_append(signer, program_id, sector_id, mode, &entry)
        .map_err(|e| format!("Signing failed: {e}"))?;
    Ok(SignedEntry {
        mode,
        entry,
        writer,
        shape_proof,
    })
}

/// A plaintext message for a public channel, signed by `signer`.
pub(crate) fn sign_public_message(
    msg: &ZMessage,
    signer: &MachineKeyPair,
    program_id: &ProgramId,
    sector_id: &SectorId,
) -> Result<SignedEntry, String> {
    let entry = msg
        .encode_canonical()
        .map_err(|e| format!("Encode failed: {e}"))?;
    sign(
        signer,
        program_id,
        sector_id,
        ChannelMode::Public,
        entry,
        None,
    )
}

/// Seal a message under the channel key, prove its shape and sign it.
/// Slow (STARK proving): call off the UI thread.
pub(crate) fn seal_message(
    msg: &ZMessage,
    key: &SectorKey,
    signer: &MachineKeyPair,
    program_id: &ProgramId,
    sector_id: &SectorId,
) -> Result<SignedEntry, String> {
    let (ciphertext, proof) = grid_sdk::interlink_seal_and_prove(msg, key, program_id, sector_id)
        .map_err(|e| format!("Sealing failed: {e}"))?;
    sign(
        signer,
        program_id,
        sector_id,
        ChannelMode::Encrypted,
        ciphertext.into_bytes(),
        Some(proof),
    )
}

/// A key record as a public entry of the channel's key sector, signed by
/// its creator.
pub(crate) fn sign_key_record(
    record: &ChannelKeyRecord,
    creator: &MachineKeyPair,
    program_id: &ProgramId,
) -> Result<(SectorId, SignedEntry), String> {
    let sector_id = sector_id_for_channel_keys(&record.channel_id);
    let entry = record
        .encode_canonical()
        .map_err(|e| format!("Encode key record failed: {e}"))?;
    let signed = sign(
        creator,
        program_id,
        &sector_id,
        ChannelMode::Public,
        entry,
        None,
    )?;
    Ok((sector_id, signed))
}

/// Append an entry to the local store with its writer (and the metadata of
/// its shape proof, like the zode keeps for verified appends).
pub(crate) fn store_entry(
    storage: &RocksStorage,
    program_id: &ProgramId,
    sector_id: &SectorId,
    signed: &SignedEntry,
) -> Result<u64, String> {
    let writer_bytes = grid_core::encode_canonical(&signed.writer)
        .map_err(|e| format!("Encode writer failed: {e}"))?;
    let index = storage
        .append(program_id, sector_id, &signed.entry)
        .map_err(|e| format!("Sector append failed: {e}"))?;
    storage
        .store_writer(program_id, sector_id, index, &writer_bytes)
        .map_err(|e| format!("Storing writer signature failed: {e}"))?;
    if let Some(proof) = &signed.shape_proof {
        let metadata = ShapeProof {
            proof_bytes: Vec::new(),
            ..proof.clone()
        };
        if let Ok(bytes) = grid_core::encode_canonical(&metadata) {
            if let Err(e) = storage.store_proof(program_id, sector_id, index, &bytes) {
                tracing::warn!(error = %e, "interlink: storing proof metadata failed");
            }
        }
    }
    Ok(index)
}

/// Store an entry locally and gossip it to peers.
pub(crate) fn store_and_publish(
    zode: &zode::Zode,
    program_id: &ProgramId,
    sector_id: &SectorId,
    signed: SignedEntry,
) -> Result<(), String> {
    let index = store_entry(zode.storage(), program_id, sector_id, &signed)?;
    let gossip = GossipSectorAppend {
        program_id: *program_id,
        sector_id: sector_id.clone(),
        index,
        payload: signed.entry,
        shape_proof: signed.shape_proof,
        mode: signed.mode,
        writer: Some(signed.writer),
    };
    let topic = grid_core::program_topic(&gossip.program_id);
    let data =
        grid_core::encode_canonical(&gossip).map_err(|e| format!("Encode gossip failed: {e}"))?;
    zode.publish(topic, data);
    Ok(())
}

fn display(msg: ZMessage, status: SignatureStatus) -> DisplayMessage {
    DisplayMessage {
        sender: msg.sender_did,
        content: msg.content,
        timestamp_ms: msg.timestamp_ms,
        signature_status: status,
    }
}

fn from_sdk(status: grid_sdk::SignatureStatus) -> SignatureStatus {
    match status {
        grid_sdk::SignatureStatus::Verified => SignatureStatus::Verified,
        grid_sdk::SignatureStatus::Failed => SignatureStatus::Failed,
        grid_sdk::SignatureStatus::NoSignature => SignatureStatus::None,
    }
}

/// Decode (and, on encrypted channels, decrypt) one entry and check its
/// writer. `writer_bytes` is the stored writer signature, if any; bytes that
/// do not decode give `Failed`.
pub(crate) fn decode_entry(
    codec: &EntryCodec,
    entry: &[u8],
    writer_bytes: Option<&[u8]>,
    program_id: &ProgramId,
    sector_id: &SectorId,
) -> Result<DisplayMessage, String> {
    let writer = writer_bytes.map(decode_writer);
    let (writer, bad_writer) = match writer {
        None => (None, false),
        Some(Ok(w)) => (Some(w), false),
        Some(Err(_)) => (None, true),
    };
    let (msg, status) = match codec {
        EntryCodec::Public => {
            let (msg, status) = message_status(entry, writer.as_ref(), program_id, sector_id);
            let msg = msg.ok_or_else(|| "Entry is not an Interlink message".to_string())?;
            (msg, status)
        }
        EntryCodec::Encrypted(key) => {
            let (msg, status) = grid_sdk::sector_decrypt_and_verify(
                entry,
                writer.as_ref(),
                key,
                program_id,
                sector_id,
            )
            .map_err(|e| format!("Entry does not decrypt: {e}"))?;
            (msg, from_sdk(status))
        }
    };
    let status = if bad_writer {
        SignatureStatus::Failed
    } else {
        status
    };
    Ok(display(msg, status))
}
