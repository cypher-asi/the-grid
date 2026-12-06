//! Reader-side checks of the writer signature stored with each entry.

use grid_core::{ChannelMode, ProgramId, SectorId, WriterSignature};
use grid_crypto::{verify_append, SectorKey};
use grid_programs_interlink::ZMessage;

use super::sector_decrypt_poseidon;
use crate::error::SdkError;

/// Result of checking an entry's writer signature against its message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureStatus {
    /// The writer signature verifies and the writer is the message's
    /// `sender_did`.
    Verified,
    /// The writer signature is malformed or invalid, or the writer is not
    /// the message's `sender_did`.
    Failed,
    /// The entry has no writer signature (an in-process service entry).
    NoSignature,
}

/// Check `writer` over `entry` as stored at `(program_id, sector_id)` in
/// `mode`, and that the writer is `sender_did`.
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
    match verify_append(writer, program_id, sector_id, mode, entry) {
        Ok(fingerprint) if fingerprint.to_did() == sender_did => SignatureStatus::Verified,
        Ok(_) | Err(_) => SignatureStatus::Failed,
    }
}

/// Decrypt a Poseidon-encrypted Interlink entry, decode the [`ZMessage`]
/// and check the entry's writer signature.
///
/// Decryption implies [`ChannelMode::Encrypted`]: the signature is checked
/// over the ciphertext in that mode. Use [`sector_verify_public`] for
/// public entries. Fails only when the entry cannot be decrypted or
/// decoded; a bad or missing signature is reported in the status.
pub fn sector_decrypt_and_verify(
    ciphertext: &[u8],
    writer: Option<&WriterSignature>,
    sector_key: &SectorKey,
    program_id: &ProgramId,
    sector_id: &SectorId,
) -> Result<(ZMessage, SignatureStatus), SdkError> {
    let plaintext = sector_decrypt_poseidon(ciphertext, sector_key, program_id, sector_id)?;
    let msg = ZMessage::decode_canonical(&plaintext).map_err(SdkError::Core)?;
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

/// Decode a public (plaintext) Interlink entry and check its writer
/// signature in [`ChannelMode::Public`].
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sector::build_sector_aad;
    use crate::sector::test_support::{machine_key, pid, sid};
    use grid_crypto::{pad_to_bucket, poseidon_encrypt_sector, sign_append};
    use grid_programs_interlink::ChannelId;
    use zid::MachineKeyPair;

    fn message(sender: &MachineKeyPair) -> ZMessage {
        ZMessage {
            sender_did: sender.public_key().did(),
            channel_id: ChannelId::from_str_id("test-channel"),
            content: "hello".into(),
            timestamp_ms: 1_700_000_000_000,
        }
    }

    fn sector_key() -> SectorKey {
        SectorKey::from_bytes([4u8; 32])
    }

    fn encrypt(msg: &ZMessage) -> Vec<u8> {
        let cbor = msg.encode_canonical().expect("encode");
        poseidon_encrypt_sector(
            &pad_to_bucket(&cbor),
            &sector_key(),
            &build_sector_aad(&pid(), &sid()),
        )
        .expect("encrypt")
    }

    fn sign(key: &MachineKeyPair, mode: ChannelMode, entry: &[u8]) -> WriterSignature {
        sign_append(key, &pid(), &sid(), mode, entry).expect("sign")
    }

    fn decrypt_status(ct: &[u8], writer: Option<&WriterSignature>) -> SignatureStatus {
        sector_decrypt_and_verify(ct, writer, &sector_key(), &pid(), &sid())
            .expect("decrypt")
            .1
    }

    #[test]
    fn encrypted_entry_statuses() {
        let sender = machine_key(1);
        let other = machine_key(2);
        let msg = message(&sender);
        let ct = encrypt(&msg);
        let mut tampered = sign(&sender, ChannelMode::Encrypted, &ct);
        tampered.signature[30] ^= 0x01;
        let mut malformed = sign(&sender, ChannelMode::Encrypted, &ct);
        malformed.key.pop();
        let cases = [
            (
                "sender",
                Some(sign(&sender, ChannelMode::Encrypted, &ct)),
                SignatureStatus::Verified,
            ),
            (
                "other writer",
                Some(sign(&other, ChannelMode::Encrypted, &ct)),
                SignatureStatus::Failed,
            ),
            (
                "public mode",
                Some(sign(&sender, ChannelMode::Public, &ct)),
                SignatureStatus::Failed,
            ),
            (
                "other entry",
                Some(sign(&sender, ChannelMode::Encrypted, b"x")),
                SignatureStatus::Failed,
            ),
            ("tampered", Some(tampered), SignatureStatus::Failed),
            ("malformed", Some(malformed), SignatureStatus::Failed),
            ("none", None, SignatureStatus::NoSignature),
        ];
        for (name, writer, expected) in cases {
            assert_eq!(decrypt_status(&ct, writer.as_ref()), expected, "{name}");
        }
    }

    #[test]
    fn decrypt_and_verify_returns_the_message() {
        let sender = machine_key(1);
        let msg = message(&sender);
        let ct = encrypt(&msg);
        let writer = sign(&sender, ChannelMode::Encrypted, &ct);
        let (decoded, status) =
            sector_decrypt_and_verify(&ct, Some(&writer), &sector_key(), &pid(), &sid())
                .expect("decrypt");
        assert_eq!(decoded, msg);
        assert_eq!(status, SignatureStatus::Verified);
    }

    #[test]
    fn wrong_sector_key_is_an_error() {
        let ct = encrypt(&message(&machine_key(1)));
        let wrong = SectorKey::from_bytes([5u8; 32]);
        assert!(sector_decrypt_and_verify(&ct, None, &wrong, &pid(), &sid()).is_err());
    }

    #[test]
    fn public_entry_statuses() {
        let sender = machine_key(1);
        let other = machine_key(2);
        let entry = message(&sender).encode_canonical().expect("encode");
        let cases = [
            (
                "sender",
                Some(sign(&sender, ChannelMode::Public, &entry)),
                SignatureStatus::Verified,
            ),
            (
                "other writer",
                Some(sign(&other, ChannelMode::Public, &entry)),
                SignatureStatus::Failed,
            ),
            (
                "encrypted mode",
                Some(sign(&sender, ChannelMode::Encrypted, &entry)),
                SignatureStatus::Failed,
            ),
            ("none", None, SignatureStatus::NoSignature),
        ];
        for (name, writer, expected) in cases {
            let (msg, status) =
                sector_verify_public(&entry, writer.as_ref(), &pid(), &sid()).expect("decode");
            assert_eq!(msg.content, "hello", "{name}");
            assert_eq!(status, expected, "{name}");
        }
    }

    #[test]
    fn public_entry_that_is_not_a_message_is_an_error() {
        assert!(sector_verify_public(b"not cbor", None, &pid(), &sid()).is_err());
    }
}
