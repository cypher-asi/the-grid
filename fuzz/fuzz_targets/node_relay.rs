//! The relay protocol (z2z protocol 4) of a live node that runs the relay
//! server: the relay message decoder and both the server side (reserve,
//! connect, data, close) and the client side (incoming circuits, data from
//! the relay) of the state machine. The first byte of a relay message is its
//! kind (0x01..=0x0b); circuit ids and node ids follow.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let target = grid_fuzz::node_target();
    let mut c = grid_fuzz::Cursor(data);
    if c.u8().is_multiple_of(4) {
        // Aim at a real node: `Connect { circuit, target: <the node> }`.
        let circuit = c.bytes(8).to_vec();
        let mut msg = vec![0x04];
        msg.extend_from_slice(&circuit);
        msg.resize(9, 0);
        msg.extend_from_slice(target.node_id().as_bytes());
        msg.extend_from_slice(c.rest());
        target.send(z2z::PROTO_RELAY, &msg);
    } else {
        target.send(z2z::PROTO_RELAY, c.rest());
    }
});
