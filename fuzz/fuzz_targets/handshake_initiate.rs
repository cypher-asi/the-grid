//! The z2z initiator (`z2z::initiate`) reading a responder that sends the
//! fuzz bytes: Accept (KEM ciphertext and nonce) and Auth_R framing, length
//! and authentication checks. Fuzz bytes cannot authenticate, so the
//! handshake must fail, and promptly once the stream ends.
#![no_main]

use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use tokio::io::AsyncWriteExt;

fuzz_target!(|data: &[u8]| {
    let initiator = grid_fuzz::signer(0);
    let expected = grid_fuzz::signer(1).node_id();
    grid_fuzz::runtime().block_on(async {
        let (mut stream, mut peer) = tokio::io::duplex(grid_fuzz::DUPLEX_BUF);
        let feed = async move {
            let _ = peer.write_all(data).await;
            let _ = peer.shutdown().await;
            peer
        };
        let run = tokio::time::timeout(
            Duration::from_secs(5),
            z2z::initiate(&mut stream, &*initiator, expected),
        );
        let (_peer, result) = tokio::join!(feed, run);
        let result = result.expect("initiate hung after the input ended");
        assert!(
            result.is_err(),
            "unauthenticated bytes completed a handshake"
        );
    });
});
