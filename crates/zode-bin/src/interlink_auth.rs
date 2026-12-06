//! Writer signatures on the Interlink tab's appends.
//!
//! Every entry this app writes is signed with the user's machine key in
//! its channel's [`ChannelMode`] (see `grid_sdk::sector`), stored with its
//! writer next to it, and gossiped with the writer so peers accept it.
//! Every entry it shows is checked against the writer stored with it,
//! whether it was written here, received by gossip or fetched in catch-up.

use std::sync::Arc;

use grid_core::{
    ChannelMode, GossipSectorAppend, ProgramId, SectorAppendRequest, SectorId,
    SectorReadLogResponse, ShapeProof, WriterSignature,
};
use grid_crypto::SectorKey;
use grid_sdk::SectorCiphertext;
use grid_storage::SectorStore;
use tracing::warn;
use zid::MachineKeyPair;

use crate::state::{DisplayMessage, SignatureStatus};

impl From<grid_sdk::SignatureStatus> for SignatureStatus {
    fn from(status: grid_sdk::SignatureStatus) -> Self {
        match status {
            grid_sdk::SignatureStatus::Verified => Self::Verified,
            grid_sdk::SignatureStatus::Failed => Self::Failed,
            grid_sdk::SignatureStatus::NoSignature => Self::None,
        }
    }
}

/// One entry signed by its writer, ready to store and gossip.
pub(crate) struct SignedAppend {
    program_id: ProgramId,
    sector_id: SectorId,
    entry: Vec<u8>,
    shape_proof: Option<ShapeProof>,
    mode: ChannelMode,
    writer: WriterSignature,
}

impl SignedAppend {
    /// Sign `ciphertext` as an encrypted entry of `(program_id, sector_id)`
    /// with `signer`.
    pub(crate) fn sign(
        signer: &MachineKeyPair,
        program_id: ProgramId,
        sector_id: SectorId,
        ciphertext: SectorCiphertext,
        shape_proof: Option<ShapeProof>,
    ) -> Result<Self, String> {
        let writer = grid_sdk::sign_encrypted_entry(signer, &program_id, &sector_id, &ciphertext)
            .map_err(|e| format!("Sign append failed: {e}"))?;
        Ok(Self {
            program_id,
            sector_id,
            entry: ciphertext.into_bytes(),
            shape_proof,
            mode: ChannelMode::Encrypted,
            writer,
        })
    }

    /// Sign `plaintext_cbor` as a public entry of `(program_id, sector_id)`
    /// with `signer`. Public entries never carry a shape proof.
    pub(crate) fn public(
        signer: &MachineKeyPair,
        program_id: ProgramId,
        sector_id: &SectorId,
        plaintext_cbor: &[u8],
    ) -> Result<Self, String> {
        let request =
            grid_sdk::public_append_request(signer, &program_id, sector_id, plaintext_cbor)
                .map_err(|e| format!("Sign append failed: {e}"))?;
        Self::from_request(request)
    }

    /// Take a signed SDK append request to store and gossip it locally.
    pub(crate) fn from_request(request: SectorAppendRequest) -> Result<Self, String> {
        let writer = request
            .writer
            .ok_or_else(|| "Append request has no writer signature".to_string())?;
        Ok(Self {
            program_id: request.program_id,
            sector_id: request.sector_id,
            entry: request.entry,
            shape_proof: request.shape_proof,
            mode: request.mode,
            writer,
        })
    }

    /// Append the entry to local storage with its proof and writer, and
    /// return its index. Losing the proof or the writer is logged: the
    /// entry is already stored, and readers then see it as unsigned.
    pub(crate) fn store<S: SectorStore>(&self, storage: &S) -> Result<u64, String> {
        let index = storage
            .append(&self.program_id, &self.sector_id, &self.entry)
            .map_err(|e| format!("Sector append failed: {e}"))?;
        if let Some(ref proof) = self.shape_proof {
            let stored = encode_cbor(proof).and_then(|bytes| {
                storage
                    .store_proof(&self.program_id, &self.sector_id, index, &bytes)
                    .map_err(|e| e.to_string())
            });
            if let Err(error) = stored {
                warn!(%error, index, "interlink: failed to store shape proof");
            }
        }
        if let Err(error) = store_writer(
            storage,
            &self.program_id,
            &self.sector_id,
            index,
            &self.writer,
        ) {
            warn!(%error, index, "interlink: failed to store writer signature");
        }
        Ok(index)
    }

    /// The gossip message announcing this entry at `index`.
    pub(crate) fn into_gossip(self, index: u64) -> GossipSectorAppend {
        GossipSectorAppend {
            program_id: self.program_id,
            sector_id: self.sector_id,
            index,
            payload: self.entry,
            shape_proof: self.shape_proof,
            mode: self.mode,
            writer: Some(self.writer),
        }
    }
}

/// Publish `gossip` on its program topic.
pub(crate) fn publish_gossip(zode: &Arc<zode::Zode>, gossip: &GossipSectorAppend) {
    let topic = grid_core::program_topic(&gossip.program_id);
    match grid_core::encode_canonical(gossip) {
        Ok(data) => zode.publish(topic, data),
        Err(error) => warn!(%error, "interlink: failed to encode gossip append"),
    }
}

/// Store entries fetched from a peer's ReadLog starting at `from_index`,
/// with the writer of each. Returns how many entries were read.
pub(crate) fn store_fetched<S: SectorStore>(
    storage: &S,
    program_id: &ProgramId,
    sector_id: &SectorId,
    from_index: u64,
    response: &SectorReadLogResponse,
) -> u64 {
    for (i, entry) in response.entries.iter().enumerate() {
        let index = from_index + i as u64;
        if !matches!(
            storage.insert_at(program_id, sector_id, index, entry),
            Ok(true)
        ) {
            continue;
        }
        let writer = response.writers.get(i).and_then(Option::as_ref);
        if let Some(writer) = writer {
            if let Err(error) = store_writer(storage, program_id, sector_id, index, writer) {
                warn!(%error, index, "interlink: failed to store fetched writer");
            }
        }
    }
    response.entries.len() as u64
}

/// Decrypt the stored entry at `index` and check it against its stored
/// writer signature.
pub(crate) fn decrypt_stored<S: SectorStore>(
    storage: &S,
    sector_key: &SectorKey,
    program_id: &ProgramId,
    sector_id: &SectorId,
    index: u64,
    ciphertext: &[u8],
) -> Result<DisplayMessage, String> {
    let writer = load_writer(storage, program_id, sector_id, index);
    let (msg, status) = grid_sdk::sector_decrypt_and_verify(
        ciphertext,
        writer.as_ref(),
        sector_key,
        program_id,
        sector_id,
    )
    .map_err(|e| format!("Decrypt: {e}"))?;
    Ok(display_message(msg, status))
}

/// Decode the stored public entry at `index` and check it against its
/// stored writer signature.
pub(crate) fn verify_public_stored<S: SectorStore>(
    storage: &S,
    program_id: &ProgramId,
    sector_id: &SectorId,
    index: u64,
    entry: &[u8],
) -> Result<DisplayMessage, String> {
    let writer = load_writer(storage, program_id, sector_id, index);
    let (msg, status) =
        grid_sdk::sector_verify_public(entry, writer.as_ref(), program_id, sector_id)
            .map_err(|e| format!("Decode: {e}"))?;
    Ok(display_message(msg, status))
}

fn display_message(msg: grid_sdk::ZMessage, status: grid_sdk::SignatureStatus) -> DisplayMessage {
    DisplayMessage {
        sender: msg.sender_did,
        content: msg.content,
        timestamp_ms: msg.timestamp_ms,
        signature_status: status.into(),
    }
}

fn store_writer<S: SectorStore>(
    storage: &S,
    program_id: &ProgramId,
    sector_id: &SectorId,
    index: u64,
    writer: &WriterSignature,
) -> Result<(), String> {
    let bytes = grid_core::encode_canonical(writer).map_err(|e| e.to_string())?;
    storage
        .store_writer(program_id, sector_id, index, &bytes)
        .map_err(|e| e.to_string())
}

/// The writer stored for an entry. An unreadable or undecodable writer is
/// treated as none, so the entry shows as unsigned.
pub(crate) fn load_writer<S: SectorStore>(
    storage: &S,
    program_id: &ProgramId,
    sector_id: &SectorId,
    index: u64,
) -> Option<WriterSignature> {
    let bytes = storage
        .get_writer(program_id, sector_id, index)
        .ok()
        .flatten()?;
    grid_core::decode_canonical(&bytes).ok()
}

fn encode_cbor(proof: &ShapeProof) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    ciborium::into_writer(proof, &mut buf).map_err(|e| format!("CBOR encode proof: {e}"))?;
    Ok(buf)
}

#[cfg(test)]
mod tests;
