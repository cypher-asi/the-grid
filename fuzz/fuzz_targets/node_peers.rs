//! The peer-exchange protocol (z2z protocol 3) of a live node: the records
//! message parser and `PeerRecord::decode` on every record in it, then the
//! peer store. The first input byte picks raw bytes, a request, or a records
//! message that starts with the client's own valid signed record (the first
//! record must be the sender's) followed by fuzz-chosen count and records.
#![no_main]

use libfuzzer_sys::fuzz_target;
use z2z::{PeerRecord, PROTO_PEERS};

fuzz_target!(|data: &[u8]| {
    let target = grid_fuzz::node_target();
    let mut c = grid_fuzz::Cursor(data);
    match c.u8() % 3 {
        0 => target.send(PROTO_PEERS, c.rest()),
        1 => {
            let mut msg = vec![1u8];
            msg.extend_from_slice(c.rest());
            target.send(PROTO_PEERS, &msg);
        }
        _ => {
            let count = c.u8();
            let seq = u64::from(c.u16());
            let tail = c.rest().to_vec();
            target.send_with(PROTO_PEERS, |signer| {
                let own = PeerRecord::sign(signer, Vec::new(), seq)
                    .expect("signs")
                    .encode();
                let mut msg = vec![2u8, count];
                msg.extend_from_slice(&(own.len() as u16).to_be_bytes());
                msg.extend_from_slice(&own);
                msg.extend_from_slice(&tail);
                msg
            });
        }
    }
});
