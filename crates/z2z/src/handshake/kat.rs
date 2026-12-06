//! Known-answer test: fixed seeds, fixed ephemeral inputs and deterministic
//! ML-DSA signing make the whole handshake reproducible, so any change to the
//! wire format, labels or key schedule changes these constants.

use tokio::io::duplex;
use zeroize::Zeroizing;

use super::*;
use crate::identity::LocalSigner;

/// Signs with the deterministic ML-DSA-87 variant (tests only).
struct DeterministicSigner(LocalSigner);

impl Signer for DeterministicSigner {
    fn verifying_key(&self) -> Vec<u8> {
        self.0.verifying_key()
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, Error> {
        self.0
            .expanded()
            .sign_deterministic(msg, &[])
            .map(|s| s.encode().to_vec())
            .map_err(|e| Error::Signing(e.to_string()))
    }
}

const NODE_I: &str = "a900f8e7e204b5577ffce00b75d07f182767083f072309edf906cdd28abedbb9";
const NODE_R: &str = "d13fa0e0d2b34bf4bc439840caaa7db7b4c8407d011edce8efcff7561eccabb3";
const TRANSCRIPT: &str = "714c6fa5767c3870e52f7da671fb380b3c5f06f9adcab6c0705fa363d10e92ba";
const KEY_I2R: &str = "f3d2f9e580101a7871a6f6885714b6e98628ae3ac61ab332ff06382b4cfeb5ae";
const KEY_R2I: &str = "b2281de154e2be7b7affb11c7a0f6740acae8831876deb1c18f45fa73c333172";

async fn run() -> (Session, Session) {
    let si = DeterministicSigner(LocalSigner::from_seed(&[0x11; 32]));
    let sr = DeterministicSigner(LocalSigner::from_seed(&[0x22; 32]));
    let expected = sr.0.node_id();
    let ri = InitiatorRandom {
        kem_seed: Zeroizing::new([0x33; 64]),
        nonce: [0x44; NONCE_LEN],
    };
    let rr = ResponderRandom {
        encap: Zeroizing::new([0x55; 32]),
        nonce: [0x66; NONCE_LEN],
    };
    let (mut a, mut b) = duplex(64 * 1024);
    let (i, r) = tokio::join!(
        initiate_with(&mut a, &si, expected, ri),
        respond_with(&mut b, &sr, rr)
    );
    (i.unwrap(), r.unwrap())
}

#[tokio::test]
async fn known_answer() {
    let (i, r) = run().await;
    let got = [
        r.peer().to_string(),
        i.peer().to_string(),
        hex::encode(i.transcript_hash()),
        hex::encode(i.send_key().as_ref()),
        hex::encode(i.recv_key().as_ref()),
    ];
    assert_eq!(got, [NODE_I, NODE_R, TRANSCRIPT, KEY_I2R, KEY_R2I]);
    assert_eq!(r.transcript_hash(), i.transcript_hash());
    assert_eq!(r.recv_key(), i.send_key());
    assert_eq!(r.send_key(), i.recv_key());
}

#[tokio::test]
async fn known_answer_is_reproducible() {
    let (a, _) = run().await;
    let (b, _) = run().await;
    assert_eq!(a.transcript_hash(), b.transcript_hash());
    assert_eq!(a.send_key(), b.send_key());
}
