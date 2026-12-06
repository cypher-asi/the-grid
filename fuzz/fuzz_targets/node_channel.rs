//! The channel protocol (z2z protocol 2) of a live node: the envelope
//! parser and the receive checks behind it (size, channel, mode, duplicate,
//! freshness, budgets, signature, policy, forwarding), the sender-key
//! message and subscribe/unsubscribe.
//!
//! The envelope parser is private, so the bytes go to a node over a real
//! authenticated connection. The first input byte picks the shape:
//! - raw bytes;
//! - an envelope signed by the client, with fuzz-chosen channel, mode,
//!   timestamp, declared body length and body (so the checks after the
//!   signature are reached), optionally with a corrupted signature;
//! - a sender-key message or a (un)subscribe message around fuzz bytes.
#![no_main]

use libfuzzer_sys::fuzz_target;
use z2z::{NodeId, Signer, PROTO_CHANNEL};

fuzz_target!(|data: &[u8]| {
    let target = grid_fuzz::node_target();
    let mut c = grid_fuzz::Cursor(data);
    match c.u8() % 4 {
        0 => target.send(PROTO_CHANNEL, c.rest()),
        1 => {
            let channel = match c.u8() % 3 {
                0 => *grid_fuzz::public_channel().id().as_bytes(),
                1 => *grid_fuzz::encrypted_channel().id().as_bytes(),
                _ => {
                    let mut id = [0u8; 32];
                    id.copy_from_slice(&{
                        let mut b = c.bytes(32).to_vec();
                        b.resize(32, 0);
                        b
                    });
                    id
                }
            };
            let mode = c.u8() % 4;
            let skew_s = i64::from(c.u16() as i16);
            let foreign_sender = c.u8().is_multiple_of(8);
            let corrupt = c.u8().is_multiple_of(8);
            let len_delta = i64::from(c.u8() as i8 % 4);
            let body = c.rest().to_vec();
            target.send_with(PROTO_CHANNEL, |signer| {
                let sender = if foreign_sender {
                    NodeId::from_verifying_key(&grid_fuzz::signer(5).verifying_key())
                } else {
                    signer.node_id()
                };
                let ts = (grid_fuzz::now_ms() as i64).saturating_add(skew_s * 1000) as u64;
                let declared = (body.len() as i64 + len_delta).max(0) as u32;
                let mut msg = vec![0u8, z2z::SUITE_V1];
                msg.extend_from_slice(&channel);
                msg.push(mode);
                msg.extend_from_slice(sender.as_bytes());
                msg.extend_from_slice(&ts.to_be_bytes());
                msg.extend_from_slice(&declared.to_be_bytes());
                msg.extend_from_slice(&body);
                let mut sig = grid_fuzz::sign_envelope(signer, &msg[1..]);
                if corrupt {
                    sig[0] ^= 1;
                }
                msg.extend_from_slice(&sig);
                msg
            });
        }
        2 => {
            let real = c.u8().is_multiple_of(2);
            let tail = c.rest().to_vec();
            target.send_with(PROTO_CHANNEL, |_| {
                let mut msg = vec![1u8];
                if real {
                    msg.extend_from_slice(&grid_fuzz::signer(5).verifying_key());
                }
                msg.extend_from_slice(&tail);
                msg
            });
        }
        _ => {
            let kind = 2 + c.u8() % 2;
            let mut msg = vec![kind];
            if c.u8().is_multiple_of(2) {
                msg.extend_from_slice(grid_fuzz::public_channel().id().as_bytes());
            }
            msg.extend_from_slice(c.rest());
            target.send(PROTO_CHANNEL, &msg);
        }
    }
});
