/// Shorten an identifier by keeping `prefix_len` leading and `suffix_len`
/// trailing characters, separated by `"..."`.
pub(crate) fn shorten_id(id: &str, prefix_len: usize, suffix_len: usize) -> String {
    let min_len = prefix_len + suffix_len + 3;
    if id.len() > min_len {
        format!("{}...{}", &id[..prefix_len], &id[id.len() - suffix_len..])
    } else {
        id.to_string()
    }
}

/// Shorten a Zode ID (`Zx` + 64 hex digits) to `Zx..<tail>`.
pub(crate) fn shorten_zid(id: &str, tail_chars: usize) -> String {
    const ZODE_PREFIX: &str = "Zx";
    match id.strip_prefix(ZODE_PREFIX) {
        Some(unique) if unique.is_ascii() && unique.len() > tail_chars => {
            format!("Zx..{}", &unique[unique.len() - tail_chars..])
        }
        _ => shorten_id(id, 4, tail_chars),
    }
}

/// Format a duration in seconds as HH:MM:SS.
pub(crate) fn format_uptime(secs: u64) -> String {
    let h = (secs / 3600) % 24;
    let m = (secs / 60) % 60;
    let s = secs % 60;
    format!("{h:02}:{m:02}:{s:02}")
}

/// Format an integer with thousand-separator commas (e.g. 9625 → "9,625").
pub(crate) fn fmt_int_comma(n: u64) -> String {
    let s = n.to_string();
    let mut result = String::with_capacity(s.len() + s.len() / 3);
    for (i, ch) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            result.push(',');
        }
        result.push(ch);
    }
    result
}

/// Format a float with thousand-separator commas on the integer part
/// and `decimals` fractional digits (e.g. 9625.9 → "9,625.9" with 1 decimal).
pub(crate) fn fmt_float_comma(v: f64, decimals: usize) -> String {
    let int_part = v.abs() as u64;
    let sign = if v < 0.0 { "-" } else { "" };
    if decimals == 0 {
        format!("{sign}{}", fmt_int_comma(int_part))
    } else {
        let frac = format!("{:.*}", decimals, v.abs().fract());
        format!("{sign}{}{}", fmt_int_comma(int_part), &frac[1..])
    }
}

/// Palette of distinct colors for nodes.
pub(crate) fn node_color(index: usize) -> eframe::egui::Color32 {
    use eframe::egui::Color32;
    const PALETTE: &[Color32] = &[
        Color32::from_rgb(0, 180, 255),
        Color32::from_rgb(46, 230, 176),
        Color32::from_rgb(255, 140, 60),
        Color32::from_rgb(180, 130, 255),
        Color32::from_rgb(255, 100, 100),
        Color32::from_rgb(255, 200, 100),
        Color32::from_rgb(100, 200, 255),
        Color32::from_rgb(100, 255, 150),
        Color32::from_rgb(255, 100, 200),
        Color32::from_rgb(200, 200, 100),
    ];
    PALETTE[index % PALETTE.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shorten_zid_keeps_tail_of_hex_id() {
        let id = format!("Zx{}", "ab".repeat(31) + "cdef");
        assert_eq!(shorten_zid(&id, 4), "Zx..cdef");
        assert_eq!(shorten_zid("Zx12", 4), "Zx12");
        assert_eq!(shorten_zid("other-identifier", 4), "othe...fier");
    }
}
