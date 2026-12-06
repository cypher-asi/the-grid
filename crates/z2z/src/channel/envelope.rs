//! The signed channel envelope and the other channel-protocol messages.
//!
//! Channel protocol (`0x0002`) message = `kind (u8) || payload`:
//! - `0` envelope: `suite (1) || channel_id (32) || mode (1) || sender (32)
//!   || timestamp_ms (u64 BE) || body_len (u32 BE) || body || signature
//!   (4627)`, signed as `ML-DSA-87("z2z:v1:channel-msg" || every byte before
//!   the signature)`.
//! - `1` sender_key: one 2592-byte ML-DSA-87 verifying key.
//! - `2` subscribe / `3` unsubscribe: one or more 32-byte channel ids.

use sha3::{Digest, Sha3_256};

use super::ChannelId;
use crate::error::Error;
use crate::identity::{verify, NodeId, Signer, SIGNATURE_LEN};
use crate::SUITE_V1;

pub(crate) const KIND_ENVELOPE: u8 = 0;
pub(crate) const KIND_SENDER_KEY: u8 = 1;
pub(crate) const KIND_SUBSCRIBE: u8 = 2;
pub(crate) const KIND_UNSUBSCRIBE: u8 = 3;

const SIGN_LABEL: &[u8] = b"z2z:v1:channel-msg";
const ID_LABEL: &[u8] = b"z2z:v1:msg-id";
/// Envelope bytes before the body.
const FIXED_LEN: usize = 1 + 32 + 1 + 32 + 8 + 4;
/// Envelope bytes besides the body.
pub(crate) const OVERHEAD: usize = FIXED_LEN + SIGNATURE_LEN;

/// A parsed envelope borrowing the received bytes.
pub(crate) struct Envelope<'a> {
    pub(crate) channel: ChannelId,
    pub(crate) mode: u8,
    pub(crate) sender: NodeId,
    pub(crate) timestamp_ms: u64,
    pub(crate) body: &'a [u8],
    /// Every byte before the signature.
    pub(crate) signed: &'a [u8],
    pub(crate) signature: &'a [u8],
}

fn array<const N: usize>(b: &[u8], at: usize) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&b[at..at + N]);
    out
}

/// Parse an envelope (without the kind byte) strictly: known suite, exact
/// length, body at most `max_body`.
pub(crate) fn parse(b: &[u8], max_body: usize) -> Result<Envelope<'_>, &'static str> {
    if b.len() < OVERHEAD {
        return Err("envelope too short");
    }
    if b[0] != SUITE_V1 {
        return Err("unknown envelope suite");
    }
    let body_len = u32::from_be_bytes(array(b, FIXED_LEN - 4)) as usize;
    if body_len > max_body {
        return Err("channel message body too large");
    }
    if b.len() != OVERHEAD + body_len {
        return Err("envelope length mismatch");
    }
    let sig_at = FIXED_LEN + body_len;
    Ok(Envelope {
        channel: ChannelId::from_bytes(array(b, 1)),
        mode: b[33],
        sender: NodeId::from_bytes(array(b, 34)),
        timestamp_ms: u64::from_be_bytes(array(b, 66)),
        body: &b[FIXED_LEN..sig_at],
        signed: &b[..sig_at],
        signature: &b[sig_at..],
    })
}

/// `SHA3-256("z2z:v1:msg-id" || signed bytes)`: the duplicate-cache key.
/// The signature is excluded, so a re-signed copy is still a duplicate.
pub(crate) fn message_id(signed: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(ID_LABEL);
    h.update(signed);
    h.finalize().into()
}

fn signing_input(signed: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(SIGN_LABEL.len() + signed.len());
    m.extend_from_slice(SIGN_LABEL);
    m.extend_from_slice(signed);
    m
}

/// Verify the envelope signature with the sender's key, which must
/// fingerprint to the envelope's sender.
pub(crate) fn verify_envelope(key: &[u8], env: &Envelope<'_>) -> bool {
    matches!(
        verify(key, &signing_input(env.signed), env.signature),
        Ok(id) if id == env.sender
    )
}

/// Fields of a new envelope.
pub(crate) struct Draft<'a> {
    pub(crate) channel: ChannelId,
    pub(crate) mode: u8,
    pub(crate) sender: NodeId,
    pub(crate) timestamp_ms: u64,
    pub(crate) body: &'a [u8],
}

/// Build and sign a channel-protocol envelope message (kind byte
/// included). Returns the message and its message id.
pub(crate) fn seal(signer: &dyn Signer, d: &Draft<'_>) -> Result<(Vec<u8>, [u8; 32]), Error> {
    let body_len = u32::try_from(d.body.len()).map_err(|_| Error::TooLong {
        what: "channel message body",
        max: u32::MAX as usize,
        got: d.body.len(),
    })?;
    let mut msg = Vec::with_capacity(1 + OVERHEAD + d.body.len());
    msg.push(KIND_ENVELOPE);
    msg.push(SUITE_V1);
    msg.extend_from_slice(d.channel.as_bytes());
    msg.push(d.mode);
    msg.extend_from_slice(d.sender.as_bytes());
    msg.extend_from_slice(&d.timestamp_ms.to_be_bytes());
    msg.extend_from_slice(&body_len.to_be_bytes());
    msg.extend_from_slice(d.body);
    let id = message_id(&msg[1..]);
    let sig = signer.sign(&signing_input(&msg[1..]))?;
    if sig.len() != SIGNATURE_LEN {
        return Err(Error::BadSignature(
            "signer returned a wrong-length signature",
        ));
    }
    msg.extend_from_slice(&sig);
    Ok((msg, id))
}

/// `kind 1 || key`.
pub(crate) fn sender_key_message(key: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(1 + key.len());
    m.push(KIND_SENDER_KEY);
    m.extend_from_slice(key);
    m
}

/// `kind 2|3 || ids`.
pub(crate) fn subscription_message<'a>(
    subscribe: bool,
    ids: impl IntoIterator<Item = &'a ChannelId>,
) -> Vec<u8> {
    let kind = if subscribe {
        KIND_SUBSCRIBE
    } else {
        KIND_UNSUBSCRIBE
    };
    let mut m = vec![kind];
    for id in ids {
        m.extend_from_slice(id.as_bytes());
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::channel::Channel;
    use crate::identity::LocalSigner;

    #[test]
    fn seal_parse_verify_round_trip() {
        let s = LocalSigner::from_seed(&[9; 32]);
        let ch = Channel::public("news");
        let draft = Draft {
            channel: ch.id(),
            mode: ch.mode() as u8,
            sender: s.node_id(),
            timestamp_ms: 1_700_000_000_000,
            body: b"hello",
        };
        let (msg, id) = seal(&s, &draft).unwrap();
        assert_eq!(msg.len(), 1 + OVERHEAD + 5);
        let env = parse(&msg[1..], 1024).unwrap();
        assert_eq!(env.channel, ch.id());
        assert_eq!(env.mode, 2);
        assert_eq!(env.sender, s.node_id());
        assert_eq!(env.timestamp_ms, 1_700_000_000_000);
        assert_eq!(env.body, b"hello");
        assert_eq!(message_id(env.signed), id);
        assert!(verify_envelope(&s.verifying_key(), &env));
        let other = LocalSigner::from_seed(&[8; 32]);
        assert!(!verify_envelope(&other.verifying_key(), &env));
    }

    #[test]
    fn parse_is_strict() {
        let s = LocalSigner::from_seed(&[9; 32]);
        let ch = Channel::encrypted("x");
        let d = Draft {
            channel: ch.id(),
            mode: ch.mode() as u8,
            sender: s.node_id(),
            timestamp_ms: 1,
            body: b"abc",
        };
        let (msg, _) = seal(&s, &d).unwrap();
        let env = &msg[1..];
        assert!(parse(env, 2).is_err(), "body over the limit");
        assert!(parse(&env[..env.len() - 1], 1024).is_err());
        let mut long = env.to_vec();
        long.push(0);
        assert!(parse(&long, 1024).is_err());
        let mut suite = env.to_vec();
        suite[0] = 2;
        assert!(parse(&suite, 1024).is_err());
        let mut body = env.to_vec();
        body[FIXED_LEN] ^= 1;
        let tampered = parse(&body, 1024).unwrap();
        assert!(!verify_envelope(&s.verifying_key(), &tampered));
    }
}
