//! `grid_core::decode_canonical::<SectorResponse>` (the grid-net / grid-core
//! decoder for sector responses): never panics, and anything it accepts is the one
//! canonical encoding of the decoded value.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    grid_fuzz::canonical_cbor::<grid_core::SectorResponse>(data);
});
