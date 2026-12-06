use tokio::io::{duplex, AsyncWriteExt, DuplexStream};

use super::*;
use crate::identity::{LocalSigner, VERIFYING_KEY_LEN};

const BUF: usize = 64 * 1024;

fn signers() -> (LocalSigner, LocalSigner) {
    (
        LocalSigner::from_seed(&[1u8; 32]),
        LocalSigner::from_seed(&[2u8; 32]),
    )
}

#[tokio::test]
async fn success_both_ways_and_keys_agree() {
    let (si, sr) = signers();
    let (mut a, mut b) = duplex(BUF);
    let (i, r) = tokio::join!(initiate(&mut a, &si, sr.node_id()), respond(&mut b, &sr));
    let i = i.unwrap();
    let (r, peer, peer_key) = r.unwrap();
    assert!(i.is_initiator() && !r.is_initiator());
    assert_eq!(i.peer(), sr.node_id());
    assert_eq!(i.peer_key(), sr.verifying_key().as_slice());
    assert_eq!(peer, si.node_id());
    assert_eq!(r.peer(), si.node_id());
    assert_eq!(peer_key, si.verifying_key());
    assert_eq!(i.transcript_hash(), r.transcript_hash());
    assert_eq!(i.send_key(), r.recv_key());
    assert_eq!(i.recv_key(), r.send_key());
    assert_ne!(i.send_key(), i.recv_key());
    assert!(!format!("{i:?}").contains("keys"));

    let (ar, aw) = tokio::io::split(a);
    let (br, bw) = tokio::io::split(b);
    let (mut ar, mut aw) = i.into_records(ar, aw, RekeyLimits::default());
    let (mut br, mut bw) = r.into_records(br, bw, RekeyLimits::default());
    aw.send(1, b"ping").await.unwrap();
    assert_eq!(br.recv().await.unwrap(), (1, b"ping".to_vec()));
    bw.send(2, b"pong").await.unwrap();
    assert_eq!(ar.recv().await.unwrap(), (2, b"pong".to_vec()));
}

#[tokio::test]
async fn fresh_ephemerals_give_fresh_sessions() {
    let (si, sr) = signers();
    let mut hashes = Vec::new();
    for _ in 0..2 {
        let (mut a, mut b) = duplex(BUF);
        let (i, r) = tokio::join!(initiate(&mut a, &si, sr.node_id()), respond(&mut b, &sr));
        r.unwrap();
        hashes.push(*i.unwrap().transcript_hash());
    }
    assert_ne!(hashes[0], hashes[1]);
}

#[tokio::test]
async fn wrong_expected_node_fails_both_sides() {
    let (si, sr) = signers();
    let other = LocalSigner::from_seed(&[3u8; 32]).node_id();
    let (a, b) = duplex(BUF);
    let (i, r) = tokio::join!(run_initiator(a, &si, other), run_responder(b, &sr));
    let i = i.0.unwrap_err();
    assert!(
        matches!(i, Error::WrongPeer { expected, got } if expected == other && got == sr.node_id())
    );
    assert!(r.is_err());
}

async fn run_initiator(
    mut s: DuplexStream,
    signer: &LocalSigner,
    expected: NodeId,
) -> (Result<Session, Error>, Option<DuplexStream>) {
    let res = initiate(&mut s, signer, expected).await;
    let keep = res.is_ok().then_some(s);
    (res, keep)
}

async fn run_responder(mut s: DuplexStream, signer: &dyn Signer) -> Result<Session, Error> {
    respond(&mut s, signer).await.map(|(s, _, _)| s)
}

/// Relay the four handshake messages, flipping one bit of message `index`
/// at `offset`, then close both sides.
async fn relay(mut a: DuplexStream, mut b: DuplexStream, index: usize, offset: usize) {
    let to_responder = [true, false, false, true];
    for (i, &forward) in to_responder.iter().enumerate() {
        let (src, dst) = if forward {
            (&mut a, &mut b)
        } else {
            (&mut b, &mut a)
        };
        let Ok(mut msg) = read_msg(src, "relay").await else {
            break;
        };
        if i == index {
            msg[offset] ^= 0x01;
        }
        if write_msg(dst, &msg, "relay").await.is_err() {
            break;
        }
    }
}

type Outcome = (
    (Result<Session, Error>, Option<DuplexStream>),
    Result<Session, Error>,
);

async fn tampered(index: usize, offset: usize) -> Outcome {
    let (si, sr) = signers();
    let (ci, ra) = duplex(BUF);
    let (rb, cr) = duplex(BUF);
    let (i, r, ()) = tokio::join!(
        run_initiator(ci, &si, sr.node_id()),
        run_responder(cr, &sr),
        relay(ra, rb, index, offset)
    );
    (i, r)
}

#[tokio::test]
async fn untampered_relay_succeeds() {
    let ((i, _), r) = tampered(usize::MAX, 0).await;
    assert_eq!(i.unwrap().transcript_hash(), r.unwrap().transcript_hash());
}

#[tokio::test]
async fn tampering_hello_accept_or_auth_r_fails_both_sides() {
    let cases = [
        (0, 0),                 // suite
        (0, 1),                 // nonce_i
        (0, 32),                // nonce_i end
        (0, 33),                // ek_i start
        (0, HELLO_LEN - 1),     // ek_i end
        (1, 0),                 // ct start
        (1, KEM_LEN - 1),       // ct end
        (1, KEM_LEN),           // nonce_r
        (1, ACCEPT_LEN - 1),    // nonce_r end
        (2, 0),                 // sealed vk_r
        (2, VERIFYING_KEY_LEN), // sealed sig_r
        (2, AUTH_LEN - 1),      // tag
    ];
    for (index, offset) in cases {
        let ((i, _), r) = tampered(index, offset).await;
        assert!(i.is_err(), "initiator accepted tamper at {index}/{offset}");
        assert!(r.is_err(), "responder accepted tamper at {index}/{offset}");
    }
}

#[tokio::test]
async fn tampering_auth_i_fails_responder_and_closes_initiator() {
    for offset in [0, VERIFYING_KEY_LEN, AUTH_LEN - 1] {
        let ((i, stream), r) = tampered(3, offset).await;
        assert!(matches!(r, Err(Error::Decrypt(_))), "{r:?}");
        // The initiator spoke last; it learns of the rejection on first read.
        let (Ok(session), Some(stream)) = (i, stream) else {
            panic!("initiator should finish its side");
        };
        let (rd, wr) = tokio::io::split(stream);
        let (mut rd, _wr) = session.into_records(rd, wr, RekeyLimits::default());
        assert!(matches!(rd.recv().await, Err(Error::Closed)));
    }
}

#[tokio::test]
async fn unknown_suite_fails() {
    let (_, sr) = signers();
    let (mut a, mut b) = duplex(BUF);
    let mut hello = vec![0u8; HELLO_LEN];
    hello[0] = 2;
    write_msg(&mut a, &hello, "test").await.unwrap();
    let res = respond(&mut b, &sr).await;
    assert!(matches!(res, Err(Error::UnknownSuite(2))));
}

#[tokio::test]
async fn wrong_length_hello_fails() {
    let (_, sr) = signers();
    for len in [0, 1, HELLO_LEN - 1, HELLO_LEN + 1] {
        let (mut a, mut b) = duplex(BUF);
        let mut hello = vec![0u8; len];
        if let Some(s) = hello.first_mut() {
            *s = crate::SUITE_V1;
        }
        write_msg(&mut a, &hello, "test").await.unwrap();
        let res = respond(&mut b, &sr).await;
        assert!(
            matches!(res, Err(Error::BadLength { .. })),
            "{len}: {res:?}"
        );
    }
}

#[tokio::test]
async fn oversize_length_prefix_fails() {
    let (si, sr) = signers();
    let (mut a, mut b) = duplex(BUF);
    let len = (crate::MAX_HANDSHAKE_MESSAGE + 1) as u32;
    a.write_all(&len.to_be_bytes()).await.unwrap();
    let res = respond(&mut b, &sr).await;
    assert!(matches!(res, Err(Error::TooLong { .. })), "{res:?}");

    // And towards the initiator: an Accept with a huge prefix.
    let (mut a, mut b) = duplex(BUF);
    let server = async move {
        let _ = read_msg(&mut b, "hello").await;
        b.write_all(&u32::MAX.to_be_bytes()).await.unwrap();
        b
    };
    let (res, _b) = tokio::join!(initiate(&mut a, &si, sr.node_id()), server);
    assert!(matches!(res, Err(Error::TooLong { .. })), "{res:?}");
}

#[tokio::test(start_paused = true)]
async fn timeout_fails_both_roles() {
    let (si, sr) = signers();
    let (mut a, _silent_a) = duplex(BUF);
    let res = initiate(&mut a, &si, sr.node_id()).await;
    assert!(matches!(res, Err(Error::Timeout(_))), "{res:?}");
    let (mut b, _silent_b) = duplex(BUF);
    let res = respond(&mut b, &sr).await;
    assert!(matches!(res, Err(Error::Timeout(_))), "{res:?}");
}

struct BadSigner(LocalSigner, bool);

impl Signer for BadSigner {
    fn verifying_key(&self) -> Vec<u8> {
        let mut vk = self.0.verifying_key();
        if self.1 {
            vk.pop();
        }
        vk
    }
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, Error> {
        let mut sig = self.0.sign(msg)?;
        sig.push(0);
        Ok(sig)
    }
}

#[tokio::test]
async fn misbehaving_signer_is_refused() {
    let (si, sr) = signers();
    for short_vk in [true, false] {
        let bad = BadSigner(LocalSigner::from_seed(&[2u8; 32]), short_vk);
        let (a, b) = duplex(BUF);
        let (i, r) = tokio::join!(run_initiator(a, &si, sr.node_id()), run_responder(b, &bad));
        assert!(r.is_err());
        assert!(i.0.is_err());
    }
}
