//! An honest initiator and responder talk through a man in the middle that
//! applies fuzz-chosen edits to the four handshake messages (flip bytes,
//! truncate, extend, lie about the length, cut the stream).
//!
//! Invariants:
//! - if both sides complete, every message arrived unmodified, both agree on
//!   the transcript and each authenticated the other's real identity;
//! - with no effective edit, both sides complete;
//! - nothing panics or hangs.
#![no_main]

use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use tokio::io::DuplexStream;

/// `true` for messages the initiator sends (Hello, Auth_I).
const FROM_INITIATOR: [bool; 4] = [true, false, false, true];

struct Edit {
    message: usize,
    op: u8,
    pos: u16,
    val: u8,
}

fn edits(data: &[u8]) -> Vec<Edit> {
    let mut c = grid_fuzz::Cursor(data);
    let mut out = Vec::new();
    while !c.is_empty() && out.len() < 16 {
        out.push(Edit {
            message: usize::from(c.u8() % 4),
            op: c.u8(),
            pos: c.u16(),
            val: c.u8(),
        });
    }
    out
}

/// What the middle forwards for one message: the declared length, the
/// bytes, and whether to cut the stream right after.
fn apply(msg: &[u8], edits: &[&Edit]) -> (u32, Vec<u8>, bool) {
    let mut out = msg.to_vec();
    let mut declared: Option<u32> = None;
    let mut cut = false;
    for e in edits {
        let at = if out.is_empty() {
            0
        } else {
            usize::from(e.pos) % out.len()
        };
        match e.op % 5 {
            0 => {
                if let Some(b) = out.get_mut(at) {
                    *b ^= e.val;
                }
            }
            1 => out.truncate(at),
            2 => out.extend(std::iter::repeat_n(e.val, usize::from(e.pos % 64) + 1)),
            3 => declared = Some(out.len() as u32 ^ (u32::from(e.pos) << 8 | u32::from(e.val))),
            _ => cut = true,
        }
    }
    (declared.unwrap_or(out.len() as u32), out, cut)
}

/// Forward the four messages with the edits. Returns whether anything
/// forwarded differed from what was sent. Dropping both ends on return
/// makes a waiting side see the end of the stream.
async fn middle(mut to_i: DuplexStream, mut to_r: DuplexStream, edits: Vec<Edit>) -> bool {
    let mut modified = false;
    for (i, from_i) in FROM_INITIATOR.iter().enumerate() {
        let (src, dst) = if *from_i {
            (&mut to_i, &mut to_r)
        } else {
            (&mut to_r, &mut to_i)
        };
        let Some(msg) = grid_fuzz::read_frame(src).await else {
            return modified;
        };
        let mine: Vec<&Edit> = edits.iter().filter(|e| e.message == i).collect();
        let (declared, out, cut) = apply(&msg, &mine);
        // Cutting the stream after the last message changes nothing.
        let cut_early = cut && i + 1 < FROM_INITIATOR.len();
        modified |= out != msg || declared as usize != out.len() || cut_early;
        // A length that does not match the bytes desynchronizes the stream:
        // close it after this message so the reader sees the end instead of
        // waiting for the handshake deadline.
        let lied = declared as usize != out.len();
        if !grid_fuzz::write_frame(dst, declared, &out).await || cut || lied {
            return modified;
        }
    }
    modified
}

fuzz_target!(|data: &[u8]| {
    let (si, sr) = (grid_fuzz::signer(0), grid_fuzz::signer(1));
    let (i_id, r_id) = (si.node_id(), sr.node_id());
    let edits = edits(data);
    grid_fuzz::runtime().block_on(async {
        let (mut i_side, mitm_i) = tokio::io::duplex(grid_fuzz::DUPLEX_BUF);
        let (mut r_side, mitm_r) = tokio::io::duplex(grid_fuzz::DUPLEX_BUF);
        let initiator = async move {
            let res = z2z::initiate(&mut i_side, &*si, r_id).await;
            drop(i_side);
            res
        };
        let responder = async move {
            let res = z2z::respond(&mut r_side, &*sr).await;
            drop(r_side);
            res
        };
        let all = async { tokio::join!(initiator, responder, middle(mitm_i, mitm_r, edits)) };
        let (ri, rr, modified) = tokio::time::timeout(Duration::from_secs(8), all)
            .await
            .expect("handshake hung");
        match (ri, rr) {
            (Ok(i), Ok((r, peer, key))) => {
                assert!(!modified, "a tampered handshake completed on both sides");
                assert_eq!(i.transcript_hash(), r.transcript_hash());
                assert_eq!(i.peer(), r_id);
                assert_eq!(peer, i_id);
                assert_eq!(r.peer(), i_id);
                assert_eq!(z2z::NodeId::from_verifying_key(&key), i_id);
            }
            _ => assert!(modified, "an untouched handshake failed"),
        }
    });
});
