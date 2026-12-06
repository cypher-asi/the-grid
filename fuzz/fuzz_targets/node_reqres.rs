//! Request/response (z2z protocol 1) and control (protocol 0) messages to
//! a live node: the request header decoder, unknown kinds and ids, error
//! responses, stray responses, and control records (keepalive, close,
//! unknown). The first input byte picks the protocol.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let target = grid_fuzz::node_target();
    let mut c = grid_fuzz::Cursor(data);
    let protocol = match c.u8() % 4 {
        0 => z2z::PROTO_CONTROL,
        1 => c.u16(),
        _ => z2z::PROTO_REQRES,
    };
    target.send(protocol, c.rest());
});
