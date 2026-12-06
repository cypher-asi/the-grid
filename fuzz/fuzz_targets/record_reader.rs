//! The z2z record layer (`RecordReader::recv`) after a fixed, honest
//! session: the fuzz input is a script of honest sends through the matching
//! `RecordWriter` (any protocol, sizes that fragment, small rekey limits so
//! rekey records appear) mixed with raw byte injection, bit flips and
//! truncation of the ciphertext stream.
//!
//! Invariant: what the reader returns is always a prefix of what the writer
//! sent (records cannot be forged, reordered, dropped from the middle or
//! replayed), and nothing panics.
#![no_main]

use libfuzzer_sys::fuzz_target;
use z2z::RekeyLimits;

fuzz_target!(|data: &[u8]| {
    let (si, sr) = (grid_fuzz::signer(2), grid_fuzz::signer(3));
    let mut c = grid_fuzz::Cursor(data);
    let limits = RekeyLimits::new(2 + u64::from(c.u8() % 16), 1 + u64::from(c.u16()) * 64)
        .expect("valid limits");
    grid_fuzz::runtime().block_on(async {
        let (initiator, responder) = grid_fuzz::handshake(&si, &sr).await;
        let stream = grid_fuzz::SharedBuf::default();
        let (_unused, mut writer) =
            initiator.into_records(tokio::io::empty(), stream.clone(), limits);

        let mut sent: Vec<(u16, Vec<u8>)> = Vec::new();
        let mut ops = 0;
        while !c.is_empty() && ops < 64 {
            ops += 1;
            match c.u8() % 4 {
                0 => {
                    let protocol = c.u16();
                    // Up to ~64 KiB: four fragments of at most 16 KiB.
                    let len = usize::from(c.u16());
                    let fill = c.u8();
                    let body: Vec<u8> = (0..len).map(|i| fill.wrapping_add(i as u8)).collect();
                    if writer.send(protocol, &body).await.is_ok() {
                        sent.push((protocol, body));
                    } else {
                        break;
                    }
                }
                1 => {
                    let n = usize::from(c.u8());
                    let raw = c.bytes(n).to_vec();
                    stream.with(|s| s.extend_from_slice(&raw));
                }
                2 => {
                    let pos = usize::from(c.u16());
                    let bit = c.u8() % 8;
                    stream.with(|s| {
                        if !s.is_empty() {
                            let at = pos % s.len();
                            s[at] ^= 1 << bit;
                        }
                    });
                }
                _ => {
                    let k = usize::from(c.u16());
                    stream.with(|s| s.truncate(s.len().saturating_sub(k)));
                }
            }
        }

        let bytes = stream.with(std::mem::take);
        let (mut reader, _unused) = responder.into_records(&bytes[..], tokio::io::sink(), limits);
        let mut received = Vec::new();
        while received.len() <= sent.len() {
            match reader.recv().await {
                Ok(msg) => received.push(msg),
                Err(_) => break,
            }
        }
        assert!(
            received.len() <= sent.len() && received[..] == sent[..received.len()],
            "the reader returned something the writer did not send, in that order"
        );
        // The loop ends on an error, and a failed reader stays failed.
        assert!(
            reader.recv().await.is_err(),
            "the reader recovered after an error"
        );
    });
});
