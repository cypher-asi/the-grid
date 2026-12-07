//! Writer-signature checks for Interlink messages (p3-write-auth).
//!
//! Encrypted channels are checked by `grid_sdk::sector_decrypt_and_verify`
//! (see `interlink::codec`).
//!
//! An Interlink entry on a public channel is the canonical CBOR of a
//! [`ZMessage`]. Its authenticity comes from the ML-DSA-87 writer signature
//! on the append, not from the message itself, so the message's claimed
//! `sender_did` must match the DID of the key that signed the append.

use grid_core::{ChannelMode, ProgramId, SectorId, WriterSignature};
use grid_programs_interlink::interlink::ZMessage;

use crate::state::SignatureStatus;

/// Channel mode of public Interlink channels, the ones [`message_status`]
/// reads.
pub(crate) const PUBLIC_MODE: ChannelMode = ChannelMode::Public;

/// Decode one Interlink entry and check its writer signature.
///
/// Returns the decoded message (`None` when the entry is not a canonical
/// `ZMessage`) and its status:
/// - `Verified`: the writer signature is valid for this entry and the
///   writer's DID equals `msg.sender_did`;
/// - `Failed`: the signature is invalid, or signed by another identity than
///   the claimed sender;
/// - `None`: no writer signature is stored for the entry.
pub(crate) fn message_status(
    entry: &[u8],
    writer: Option<&WriterSignature>,
    program_id: &ProgramId,
    sector_id: &SectorId,
) -> (Option<ZMessage>, SignatureStatus) {
    let msg = ZMessage::decode_canonical(entry).ok();
    let Some(writer) = writer else {
        return (msg, SignatureStatus::None);
    };
    let sender = msg
        .as_ref()
        .and_then(|m| zid::Fingerprint::from_did(&m.sender_did).ok());
    let status = match grid_crypto::verify_append_writer(
        writer,
        program_id,
        sector_id,
        PUBLIC_MODE,
        entry,
    ) {
        Ok(writer) if sender.is_some_and(|fp| writer.matches(fp)) => SignatureStatus::Verified,
        _ => SignatureStatus::Failed,
    };
    (msg, status)
}

/// Decode a stored writer signature (canonical CBOR of [`WriterSignature`]).
///
/// Bytes that do not decode yield a `Failed` status for the entry rather
/// than `None`: something was stored, and it is not a valid signature.
pub(crate) fn decode_writer(bytes: &[u8]) -> Result<WriterSignature, String> {
    grid_core::decode_canonical::<WriterSignature>(bytes).map_err(|e| format!("writer: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use grid_programs_interlink::interlink::ChannelId;
    use zid::testkit::derive_machine_keypair_from_seed;
    use zid::{IdentityId, MachineId, MachineKeyCapabilities, MachineKeyPair};

    fn machine(seed: u8) -> MachineKeyPair {
        derive_machine_keypair_from_seed(
            &[seed; 32],
            IdentityId::new([seed; 16]),
            MachineId::new([seed; 16]),
            0,
            MachineKeyCapabilities::SIGN,
        )
        .expect("machine key")
    }

    fn ids() -> (ProgramId, SectorId) {
        let channel = ChannelId::from_str_id("TEST");
        (ProgramId::from([7; 32]), channel.sector_id(PUBLIC_MODE))
    }

    fn entry_from(sender_did: &str) -> Vec<u8> {
        ZMessage {
            sender_did: sender_did.to_string(),
            channel_id: ChannelId::from_str_id("TEST"),
            content: "hello".into(),
            timestamp_ms: 42,
        }
        .encode_canonical()
        .expect("encode")
    }

    fn sign(key: &MachineKeyPair, entry: &[u8]) -> WriterSignature {
        let (pid, sid) = ids();
        grid_crypto::sign_append(key, &pid, &sid, PUBLIC_MODE, entry).expect("sign")
    }

    #[test]
    fn correct_writer_is_verified() {
        let key = machine(1);
        let entry = entry_from(&key.public_key().did());
        let writer = sign(&key, &entry);
        let (pid, sid) = ids();
        let (msg, status) = message_status(&entry, Some(&writer), &pid, &sid);
        assert_eq!(status, SignatureStatus::Verified);
        assert_eq!(msg.expect("message").content, "hello");
    }

    #[test]
    fn current_writer_verifies_legacy_sender_without_rewriting_it() {
        let key = machine(1);
        let did = key.public_key().fingerprint_v2().to_did();
        let entry = entry_from(&did);
        let writer = sign(&key, &entry);
        let (pid, sid) = ids();
        let (msg, status) = message_status(&entry, Some(&writer), &pid, &sid);
        assert_eq!(status, SignatureStatus::Verified);
        assert_eq!(msg.expect("message").sender_did, did);
    }

    #[test]
    fn writer_signature_survives_canonical_round_trip() {
        let key = machine(1);
        let entry = entry_from(&key.public_key().did());
        let bytes = grid_core::encode_canonical(&sign(&key, &entry)).expect("encode");
        let writer = decode_writer(&bytes).expect("decode");
        let (pid, sid) = ids();
        let (_, status) = message_status(&entry, Some(&writer), &pid, &sid);
        assert_eq!(status, SignatureStatus::Verified);
    }

    #[test]
    fn writer_of_another_identity_fails() {
        let claimed = machine(1);
        let signer = machine(2);
        let entry = entry_from(&claimed.public_key().did());
        let writer = sign(&signer, &entry);
        let (pid, sid) = ids();
        let (msg, status) = message_status(&entry, Some(&writer), &pid, &sid);
        assert_eq!(status, SignatureStatus::Failed);
        assert!(msg.is_some());
    }

    #[test]
    fn tampered_entry_fails() {
        let key = machine(1);
        let entry = entry_from(&key.public_key().did());
        let writer = sign(&key, &entry);
        let tampered = ZMessage {
            content: "goodbye".into(),
            ..ZMessage::decode_canonical(&entry).expect("decode")
        }
        .encode_canonical()
        .expect("encode");
        let (pid, sid) = ids();
        let (msg, status) = message_status(&tampered, Some(&writer), &pid, &sid);
        assert_eq!(status, SignatureStatus::Failed);
        assert_eq!(msg.expect("message").content, "goodbye");
    }

    #[test]
    fn other_sector_fails() {
        let key = machine(1);
        let entry = entry_from(&key.public_key().did());
        let writer = sign(&key, &entry);
        let (pid, _) = ids();
        let other = ChannelId::from_str_id("OTHER").sector_id(PUBLIC_MODE);
        let (_, status) = message_status(&entry, Some(&writer), &pid, &other);
        assert_eq!(status, SignatureStatus::Failed);
    }

    #[test]
    fn missing_writer_is_none() {
        let key = machine(1);
        let entry = entry_from(&key.public_key().did());
        let (pid, sid) = ids();
        let (msg, status) = message_status(&entry, None, &pid, &sid);
        assert_eq!(status, SignatureStatus::None);
        assert!(msg.is_some());
    }

    #[test]
    fn undecodable_entry_has_no_message() {
        let (pid, sid) = ids();
        let (msg, status) = message_status(b"not cbor", None, &pid, &sid);
        assert!(msg.is_none());
        assert_eq!(status, SignatureStatus::None);
    }
}
