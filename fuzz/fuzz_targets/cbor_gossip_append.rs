//! `grid_core::decode_canonical::<GossipSectorAppend>` (the grid-net / grid-core
//! decoder for gossip sector appends on program topics): never panics, and anything it accepts is the one
//! canonical encoding of the decoded value.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    grid_fuzz::canonical_cbor::<grid_core::GossipSectorAppend>(data);
});
