//! Signed appends, one entry point per channel mode (see the invariant on
//! [`super`]).

use grid_core::{
    ChannelMode, ProgramId, SectorAppendRequest, SectorAppendResponse, SectorId, SectorRequest,
    SectorResponse, ShapeProof, WriterSignature,
};
use grid_crypto::{sign_append, AppendSigner};

use super::{send_sector_request, unexpected_response, SectorCiphertext};
use crate::client::Client;
use crate::error::SdkError;

/// Sign `ciphertext` as an encrypted entry of `(program_id, sector_id)`.
///
/// For callers that write the entry themselves (local storage plus
/// gossip) instead of sending a [`SectorAppendRequest`].
pub fn sign_encrypted_entry(
    signer: &dyn AppendSigner,
    program_id: &ProgramId,
    sector_id: &SectorId,
    ciphertext: &SectorCiphertext,
) -> Result<WriterSignature, SdkError> {
    sign_append(
        signer,
        program_id,
        sector_id,
        ChannelMode::Encrypted,
        ciphertext.as_bytes(),
    )
    .map_err(SdkError::Crypto)
}

/// Build a signed [`ChannelMode::Encrypted`] append request.
pub fn encrypted_append_request(
    signer: &dyn AppendSigner,
    program_id: &ProgramId,
    sector_id: &SectorId,
    ciphertext: &SectorCiphertext,
    shape_proof: Option<ShapeProof>,
) -> Result<SectorAppendRequest, SdkError> {
    let writer = sign_encrypted_entry(signer, program_id, sector_id, ciphertext)?;
    Ok(SectorAppendRequest {
        program_id: *program_id,
        sector_id: sector_id.clone(),
        entry: ciphertext.as_bytes().to_vec(),
        shape_proof,
        mode: ChannelMode::Encrypted,
        writer: Some(writer),
    })
}

/// Build a signed [`ChannelMode::Public`] append request.
///
/// `plaintext_cbor` is stored as is and readable by anyone; the zode
/// checks it against the program's field schema. Public entries never carry
/// a shape proof.
pub fn public_append_request(
    signer: &dyn AppendSigner,
    program_id: &ProgramId,
    sector_id: &SectorId,
    plaintext_cbor: &[u8],
) -> Result<SectorAppendRequest, SdkError> {
    let writer = sign_append(
        signer,
        program_id,
        sector_id,
        ChannelMode::Public,
        plaintext_cbor,
    )
    .map_err(SdkError::Crypto)?;
    Ok(SectorAppendRequest {
        program_id: *program_id,
        sector_id: sector_id.clone(),
        entry: plaintext_cbor.to_vec(),
        shape_proof: None,
        mode: ChannelMode::Public,
        writer: Some(writer),
    })
}

/// Append ciphertext to an encrypted channel via a connected Zode, signed
/// by `signer`.
pub async fn sector_append_encrypted(
    client: &Client,
    signer: &dyn AppendSigner,
    program_id: &ProgramId,
    sector_id: &SectorId,
    ciphertext: &SectorCiphertext,
    shape_proof: Option<ShapeProof>,
) -> Result<SectorAppendResponse, SdkError> {
    let request = encrypted_append_request(signer, program_id, sector_id, ciphertext, shape_proof)?;
    send_append(client, request).await
}

/// Append plaintext canonical CBOR to a public channel via a connected
/// Zode, signed by `signer`.
pub async fn sector_append_public(
    client: &Client,
    signer: &dyn AppendSigner,
    program_id: &ProgramId,
    sector_id: &SectorId,
    plaintext_cbor: &[u8],
) -> Result<SectorAppendResponse, SdkError> {
    let request = public_append_request(signer, program_id, sector_id, plaintext_cbor)?;
    send_append(client, request).await
}

pub(super) async fn send_append(
    client: &Client,
    request: SectorAppendRequest,
) -> Result<SectorAppendResponse, SdkError> {
    match send_sector_request(client, &SectorRequest::Append(request)).await? {
        SectorResponse::Append(r) => Ok(r),
        _ => Err(unexpected_response()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sector::test_support::{machine_key, pid, sid};
    use grid_crypto::verify_append;

    fn ciphertext() -> SectorCiphertext {
        SectorCiphertext(b"opaque ciphertext".to_vec())
    }

    #[test]
    fn encrypted_request_is_signed_in_encrypted_mode() {
        let key = machine_key(1);
        let ct = ciphertext();
        let req = encrypted_append_request(&key, &pid(), &sid(), &ct, None).expect("request");
        assert_eq!(req.mode, ChannelMode::Encrypted);
        assert_eq!(req.entry, ct.as_bytes());
        let writer = req.writer.as_ref().expect("writer");
        let fingerprint = verify_append(writer, &pid(), &sid(), ChannelMode::Encrypted, &req.entry)
            .expect("verify");
        assert_eq!(fingerprint, key.public_key().fingerprint());
        assert!(verify_append(writer, &pid(), &sid(), ChannelMode::Public, &req.entry).is_err());
    }

    #[test]
    fn public_request_is_signed_in_public_mode_without_proof() {
        let key = machine_key(2);
        let req = public_append_request(&key, &pid(), &sid(), b"cbor").expect("request");
        assert_eq!(req.mode, ChannelMode::Public);
        assert!(req.shape_proof.is_none());
        assert_eq!(req.entry, b"cbor");
        let writer = req.writer.as_ref().expect("writer");
        let fingerprint =
            verify_append(writer, &pid(), &sid(), ChannelMode::Public, b"cbor").expect("verify");
        assert_eq!(fingerprint, key.public_key().fingerprint());
        assert!(verify_append(writer, &pid(), &sid(), ChannelMode::Encrypted, b"cbor").is_err());
    }

    #[test]
    fn sign_encrypted_entry_matches_the_request_writer() {
        let key = machine_key(3);
        let ct = ciphertext();
        let writer = sign_encrypted_entry(&key, &pid(), &sid(), &ct).expect("sign");
        assert!(verify_append(
            &writer,
            &pid(),
            &sid(),
            ChannelMode::Encrypted,
            ct.as_bytes()
        )
        .is_ok());
    }
}
