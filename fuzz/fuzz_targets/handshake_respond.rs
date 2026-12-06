//! The z2z responder (`z2z::respond`) reading an initiator that sends the
//! fuzz bytes: the Hello parser (suite, nonce, ML-KEM-1024 key), message
//! framing and length checks, and the Auth_I check. Fuzz bytes cannot
//! authenticate, so the handshake must fail, and it must fail promptly once
//! the stream ends (no wait for the 10 s handshake deadline).
#![no_main]

use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use tokio::io::AsyncWriteExt;

fuzz_target!(|data: &[u8]| {
    let responder = grid_fuzz::signer(0);
    grid_fuzz::runtime().block_on(async {
        let (mut peer, mut stream) = tokio::io::duplex(grid_fuzz::DUPLEX_BUF);
        let feed = async move {
            let _ = peer.write_all(data).await;
            let _ = peer.shutdown().await;
            // Keep the stream open, so the responder's replies are written.
            peer
        };
        let run = tokio::time::timeout(
            Duration::from_secs(5),
            z2z::respond(&mut stream, &*responder),
        );
        let (_peer, result) = tokio::join!(feed, run);
        let result = result.expect("respond hung after the input ended");
        assert!(
            result.is_err(),
            "unauthenticated bytes completed a handshake"
        );
    });
});
