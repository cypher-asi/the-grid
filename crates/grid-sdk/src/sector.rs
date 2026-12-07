use grid_core::{
    ProgramId, SectorAppendRequest, SectorAppendResponse, SectorId, SectorLogLengthRequest,
    SectorLogLengthResponse, SectorReadLogRequest, SectorReadLogResponse, SectorRequest,
    SectorResponse, ShapeProof,
};
use grid_crypto::{pad_to_bucket, unpad_from_bucket, SectorKey};

use grid_core::{ChannelMode, WriterSignature};
use grid_crypto::AppendSigner;
use grid_programs_interlink::{InterlinkDescriptor, ZMessage};

use crate::client::{Client, PendingRequest};
use crate::error::SdkError;

mod channel;

pub use channel::{
    first_channel_key_creator, latest_channel_key_record, latest_channel_key_record_by,
};

pub use grid_crypto::{derive_sector_id, CryptoError};

/// Signature verification result for decrypted messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureStatus {
    /// The writer signature verifies and the writer is the sender.
    Verified,
    /// The writer signature is invalid or the writer is not the sender.
    Failed,
    /// The entry has no writer signature.
    NoSignature,
}

/// Ciphertext produced by the SDK's encrypt functions. Only this type can be
/// appended to an encrypted channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectorCiphertext(Vec<u8>);

impl SectorCiphertext {
    /// The ciphertext bytes.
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
) -> Result<Vec<u8>, SdkError> {
    let padded = pad_to_bucket(plaintext);
    let aad = build_sector_aad(program_id, sector_id);
    let ciphertext =
        grid_crypto::encrypt_sector(&padded, sector_key, &aad).map_err(SdkError::Crypto)?;
    Ok(ciphertext)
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

/// Encrypt with the Poseidon2 cipher AND generate a STARK shape proof.
///
/// `plaintext_cbor` is the message encoded to canonical CBOR, at most
/// 4101 bytes. The cipher pads it itself. Returns `(ciphertext, ShapeProof)`.
pub fn sector_encrypt_and_prove(
    plaintext_cbor: &[u8],
    sector_key: &SectorKey,
    program_id: &ProgramId,
    sector_id: &SectorId,
) -> Result<(Vec<u8>, ShapeProof), SdkError> {
    grid_proof_stark::seal_and_prove(plaintext_cbor, sector_key, program_id, sector_id)
        .map_err(SdkError::Proof)
}

/// Like [`sector_encrypt`], for appending to an encrypted channel.
pub fn sector_seal(
    plaintext: &[u8],
    sector_key: &SectorKey,
    program_id: &ProgramId,
    sector_id: &SectorId,
) -> Result<SectorCiphertext, SdkError> {
    sector_encrypt(plaintext, sector_key, program_id, sector_id).map(SectorCiphertext)
}

/// Like [`sector_encrypt_and_prove`], for appending to an encrypted channel.
pub fn sector_seal_and_prove(
    plaintext_cbor: &[u8],
    sector_key: &SectorKey,
    program_id: &ProgramId,
    sector_id: &SectorId,
) -> Result<(SectorCiphertext, ShapeProof), SdkError> {
    let (ciphertext, proof) =
        sector_encrypt_and_prove(plaintext_cbor, sector_key, program_id, sector_id)?;
    Ok((SectorCiphertext(ciphertext), proof))
}

/// Encrypt an Interlink message in the Interlink fixed layout AND prove
/// that the ciphertext is its encryption and that the record conforms to
/// the layout (what Interlink v2 zodes require on encrypted channels).
pub fn interlink_seal_and_prove(
    message: &ZMessage,
    sector_key: &SectorKey,
    program_id: &ProgramId,
    sector_id: &SectorId,
) -> Result<(SectorCiphertext, ShapeProof), SdkError> {
    let (ciphertext, proof) = grid_proof_stark::seal_and_prove_record(
        &InterlinkDescriptor::fixed_layout(),
        &message.to_layout_values(),
        sector_key,
        program_id,
        sector_id,
    )?;
    Ok((SectorCiphertext(ciphertext), proof))
}

/// Decrypt and authenticate a ciphertext made by [`sector_encrypt_and_prove`].
pub fn sector_open_stark(
    ciphertext: &[u8],
    sector_key: &SectorKey,
    program_id: &ProgramId,
    sector_id: &SectorId,
) -> Result<Vec<u8>, SdkError> {
    grid_proof_stark::open(ciphertext, sector_key, program_id, sector_id).map_err(SdkError::Proof)
}

/// Check an entry's writer signature and that the writer is the message's
/// claimed sender.
///
/// [`SignatureStatus::Verified`] when the signature verifies over exactly
/// these inputs and the writer's DID equals `sender_did`;
/// [`SignatureStatus::Failed`] when it does not; [`SignatureStatus::NoSignature`]
/// without a writer.
pub fn verify_writer(
    writer: Option<&WriterSignature>,
    program_id: &ProgramId,
    sector_id: &SectorId,
    mode: ChannelMode,
    entry: &[u8],
    sender_did: &str,
) -> SignatureStatus {
    let Some(writer) = writer else {
        return SignatureStatus::NoSignature;
    };
    match grid_crypto::verify_append_writer(writer, program_id, sector_id, mode, entry) {
        Ok(writer) if zid::Fingerprint::from_did(sender_did).is_ok_and(|fp| writer.matches(fp)) => {
            SignatureStatus::Verified
        }
        _ => SignatureStatus::Failed,
    }
}

/// Decrypt an encrypted Interlink entry (made by
/// [`interlink_seal_and_prove`]) and check its writer against the message's
/// sender.
pub fn sector_decrypt_and_verify(
    ciphertext: &[u8],
    writer: Option<&WriterSignature>,
    sector_key: &SectorKey,
    program_id: &ProgramId,
    sector_id: &SectorId,
) -> Result<(ZMessage, SignatureStatus), SdkError> {
    let record = grid_proof_stark::open_record(
        &InterlinkDescriptor::fixed_layout(),
        ciphertext,
        sector_key,
        program_id,
        sector_id,
    )?;
    let msg = ZMessage::from_layout_values(record).map_err(SdkError::Core)?;
    let status = verify_writer(
        writer,
        program_id,
        sector_id,
        ChannelMode::Encrypted,
        ciphertext,
        &msg.sender_did,
    );
    Ok((msg, status))
}

/// Decode a public Interlink entry and check its writer against the
/// message's sender.
pub fn sector_verify_public(
    entry: &[u8],
    writer: Option<&WriterSignature>,
    program_id: &ProgramId,
    sector_id: &SectorId,
) -> Result<(ZMessage, SignatureStatus), SdkError> {
    let msg = ZMessage::decode_canonical(entry).map_err(SdkError::Core)?;
    let status = verify_writer(
        writer,
        program_id,
        sector_id,
        ChannelMode::Public,
        entry,
        &msg.sender_did,
    );
    Ok((msg, status))
}

/// Append ciphertext to an encrypted channel, signed by `signer`.
///
/// Only [`SectorCiphertext`] (made by the SDK's encrypt functions) is
/// accepted, so plaintext cannot be sent to an encrypted channel.
pub async fn sector_append_encrypted(
    client: &Client,
    signer: &dyn AppendSigner,
    program_id: &ProgramId,
    sector_id: &SectorId,
    ciphertext: &SectorCiphertext,
    shape_proof: Option<ShapeProof>,
) -> Result<SectorAppendResponse, SdkError> {
    let request = signed_request(
        signer,
        program_id,
        sector_id,
        ChannelMode::Encrypted,
        ciphertext.as_bytes(),
        shape_proof,
    )?;
    send_append(client, request).await
}

/// Append a plaintext CBOR entry to a public channel, signed by `signer`.
pub async fn sector_append_public(
    client: &Client,
    signer: &dyn AppendSigner,
    program_id: &ProgramId,
    sector_id: &SectorId,
    plaintext_cbor: &[u8],
) -> Result<SectorAppendResponse, SdkError> {
    let request = signed_request(
        signer,
        program_id,
        sector_id,
        ChannelMode::Public,
        plaintext_cbor,
        None,
    )?;
    send_append(client, request).await
}

fn signed_request(
    signer: &dyn AppendSigner,
    program_id: &ProgramId,
    sector_id: &SectorId,
    mode: ChannelMode,
    entry: &[u8],
    shape_proof: Option<ShapeProof>,
) -> Result<SectorAppendRequest, SdkError> {
    let writer = grid_crypto::sign_append(signer, program_id, sector_id, mode, entry)?;
    Ok(SectorAppendRequest {
        program_id: *program_id,
        sector_id: sector_id.clone(),
        entry: entry.to_vec(),
        shape_proof,
        mode,
        writer: Some(writer),
    })
}

async fn send_append(
    client: &Client,
    request: SectorAppendRequest,
) -> Result<SectorAppendResponse, SdkError> {
    match send_sector_request(client, &SectorRequest::Append(request)).await? {
        SectorResponse::Append(r) => Ok(r),
        _ => Err(SdkError::Other("unexpected sector response variant".into())),
    }
}

/// Read log entries from a sector via a connected Zode.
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

    let response = send_sector_request(client, &request).await?;
    match response {
        SectorResponse::ReadLog(r) => Ok(r),
        _ => Err(SdkError::Other("unexpected sector response variant".into())),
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

    let response = send_sector_request(client, &request).await?;
    match response {
        SectorResponse::LogLength(r) => Ok(r),
        _ => Err(SdkError::Other("unexpected sector response variant".into())),
    }
}

async fn send_sector_request(
    client: &Client,
    request: &SectorRequest,
) -> Result<SectorResponse, SdkError> {
    let peers = client.connected_peers().await;
    if peers.is_empty() {
        return Err(SdkError::NoPeers);
    }

    let peer = peers[0];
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
mod tests {
    use super::*;
    use zid::testkit::derive_identity_signing_key_from_seed;
    use zid::{IdentityId, MachineId, MachineKeyCapabilities};

    fn key(seed: u8) -> zid::IdentitySigningKey {
        derive_identity_signing_key_from_seed(&[seed; 32], IdentityId::new([seed; 16]))
            .expect("key")
    }

    fn message(sender_did: String) -> Vec<u8> {
        ZMessage {
            sender_did,
            channel_id: grid_programs_interlink::ChannelId::from_str_id("c"),
            content: "hi".into(),
            timestamp_ms: 1,
        }
        .encode_canonical()
        .expect("encode")
    }

    #[test]
    fn public_entry_status_follows_the_writer() {
        let (pid, sid) = (ProgramId::from([1; 32]), SectorId::from_bytes(vec![2; 32]));
        let alice = key(1);
        let entry = message(alice.did());
        let sign = |k: &zid::IdentitySigningKey, e: &[u8]| {
            grid_crypto::sign_append(k, &pid, &sid, ChannelMode::Public, e).expect("sign")
        };
        let ok = sign(&alice, &entry);
        let impostor = sign(&key(2), &entry);
        let tampered = message(key(3).did());
        let cases = [
            (entry.clone(), Some(&ok), SignatureStatus::Verified),
            (entry.clone(), Some(&impostor), SignatureStatus::Failed),
            (tampered, Some(&ok), SignatureStatus::Failed),
            (entry.clone(), None, SignatureStatus::NoSignature),
        ];
        for (bytes, writer, expected) in cases {
            let (_, status) = sector_verify_public(&bytes, writer, &pid, &sid).expect("decode");
            assert_eq!(status, expected);
        }
        let wrong_mode = verify_writer(
            Some(&ok),
            &pid,
            &sid,
            ChannelMode::Encrypted,
            &entry,
            &alice.did(),
        );
        assert_eq!(wrong_mode, SignatureStatus::Failed);
    }

    #[test]
    fn encrypted_entry_status_follows_the_writer() {
        let (pid, sid) = (ProgramId::from([1; 32]), SectorId::from_bytes(vec![2; 32]));
        let alice = zid::testkit::derive_machine_keypair_from_seed(
            &[1; 32],
            IdentityId::new([1; 16]),
            MachineId::new([2; 16]),
            0,
            MachineKeyCapabilities::FULL_DEVICE,
        )
        .expect("machine key");
        // The fixed-layout sender slot fits the historical address. A current
        // machine writer authenticates that address as well as its full v3 key.
        let sender = alice.public_key().fingerprint_v2().to_did();
        let sector_key = SectorKey::generate();
        let plaintext = ZMessage::decode_canonical(&message(sender.clone())).expect("message");
        let (ct, proof) =
            interlink_seal_and_prove(&plaintext, &sector_key, &pid, &sid).expect("proves");
        assert_eq!(
            proof.schema_hash.as_ref(),
            InterlinkDescriptor::fixed_layout().hash().as_slice()
        );
        let ct = ct.into_bytes();
        let writer = grid_crypto::sign_append(&alice, &pid, &sid, ChannelMode::Encrypted, &ct)
            .expect("sign");
        let (msg, status) =
            sector_decrypt_and_verify(&ct, Some(&writer), &sector_key, &pid, &sid).expect("open");
        assert_eq!(msg, plaintext);
        assert_eq!(status, SignatureStatus::Verified);
        assert_eq!(msg.sender_did, sender);
    }

    #[test]
    fn sealed_and_proved_entries_open_and_carry_a_stark_proof() {
        let (pid, sid) = (ProgramId::from([1; 32]), SectorId::from_bytes(vec![2; 32]));
        let sector_key = SectorKey::generate();
        let plaintext = message(key(1).did());
        let (ct, proof) =
            sector_seal_and_prove(&plaintext, &sector_key, &pid, &sid).expect("proves");
        assert_eq!(proof.proof_system, grid_core::ProofSystem::Stark);
        assert_eq!(
            sector_open_stark(ct.as_bytes(), &sector_key, &pid, &sid).expect("opens"),
            plaintext
        );
        let too_big = vec![0u8; 5000];
        assert!(sector_seal_and_prove(&too_big, &sector_key, &pid, &sid).is_err());
    }
}
