//! The address parsers: `z2z::Addr::from_str` and grid-net's
//! `parse_addr` / `parse_zode_id` (which accept the display-only `Zx`
//! prefix). They never panic; a parsed address displays as a string that
//! parses back to the same address; grid-net accepts everything z2z does,
//! with the same result.
#![no_main]

use libfuzzer_sys::fuzz_target;
use z2z::Addr;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    let _ = grid_net::parse_zode_id(s);
    let via_grid = grid_net::parse_addr(s);
    if let Ok(addr) = s.parse::<Addr>() {
        let shown = addr.to_string();
        assert_eq!(
            shown.parse::<Addr>().ok(),
            Some(addr.clone()),
            "display {shown:?}"
        );
        assert_eq!(via_grid.ok(), Some(addr), "grid-net disagrees on {s:?}");
    }
    if let Ok(addr) = grid_net::parse_addr(s) {
        let shown = addr.to_string();
        assert_eq!(shown.parse::<Addr>().ok(), Some(addr), "display {shown:?}");
    }
});
