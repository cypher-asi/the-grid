//! `z2z::PeerRecord::decode`, the strict signed peer-record decoder:
//! - on raw bytes it never panics, and anything it accepts re-encodes to
//!   exactly the input;
//! - inputs starting with `0xff` build addresses for a fixed signer from the
//!   fuzz bytes (host and port, through the public address parser): any
//!   record `PeerRecord::sign` accepts must decode back to itself.
#![no_main]

use libfuzzer_sys::fuzz_target;
use z2z::{Addr, PeerRecord};

fuzz_target!(|data: &[u8]| {
    if let Some((&0xff, rest)) = data.split_first() {
        let signer = grid_fuzz::signer(4);
        let mut c = grid_fuzz::Cursor(rest);
        let seq = u64::from(c.u16());
        let mut addrs = Vec::new();
        for part in c.rest().split(|b| *b == b'\n').take(10) {
            let Ok(host_port) = std::str::from_utf8(part) else {
                continue;
            };
            let relayed = host_port.starts_with('~');
            let host_port = host_port.trim_start_matches('~');
            let s = if relayed {
                format!(
                    "z2z://{}@relay/{}@{host_port}",
                    signer.node_id(),
                    grid_fuzz::signer(5).node_id()
                )
            } else {
                format!("z2z://{}@{host_port}", signer.node_id())
            };
            if let Ok(addr) = s.parse::<Addr>() {
                addrs.push(addr);
            }
        }
        if let Ok(record) = PeerRecord::sign(&*signer, addrs, seq) {
            let encoded = record.encode();
            let decoded = PeerRecord::decode(&encoded)
                .unwrap_or_else(|e| panic!("a signed record does not decode: {e} ({record:?})"));
            assert_eq!(decoded, record);
        }
        return;
    }
    if let Ok(record) = PeerRecord::decode(data) {
        assert_eq!(record.encode(), data, "accepted a non-canonical record");
    }
});
