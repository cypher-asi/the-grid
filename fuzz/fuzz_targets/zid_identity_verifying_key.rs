//! `zid::IdentityVerifyingKey::from_bytes`, a strict decoder: never panics, and anything it
//! accepts re-encodes to exactly the input.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(value) = zid::IdentityVerifyingKey::from_bytes(data) {
        assert_eq!(value.to_bytes(), data, "accepted a non-canonical encoding");
        assert_eq!(
            zid::IdentityVerifyingKey::from_bytes(&value.to_bytes())
                .ok()
                .as_ref(),
            Some(&value),
            "round trip changed the value"
        );
    }
});
