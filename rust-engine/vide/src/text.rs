//! Python string semantics that differ from Rust's.
use std::borrow::Cow;

/// Characters `str.strip()` and `\s` treat as space: Unicode whitespace plus
/// four ASCII separators.
pub fn is_space(c: char) -> bool {
    c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
}

/// Characters that take no space on the screen. `fuzzy._INVISIBLE` has the same
/// ranges and says why.
pub fn is_invisible(c: char) -> bool {
    matches!(c as u32,
        0..=8 | 0xe..=0x1f | 0x7f..=0x84 | 0x86..=0x9f | 0xad | 0x34f | 0x600..=0x605
        | 0x61c | 0x6dd | 0x70f | 0x890..=0x891 | 0x8e2 | 0x115f..=0x1160 | 0x17b4..=0x17b5
        | 0x180b..=0x180f | 0x200b..=0x200f | 0x202a..=0x202e | 0x2060..=0x206f | 0x3164
        | 0xfe00..=0xfe0f | 0xfeff | 0xffa0 | 0xfff0..=0xfffb | 0x110bd | 0x110cd
        | 0x13430..=0x1343f | 0x1bca0..=0x1bca3 | 0x1d173..=0x1d17a | 0xe0000..=0xe0fff)
}

/// `text` without the characters a user cannot see.
pub fn displayed(text: Cow<'_, str>) -> Cow<'_, str> {
    if text.contains(is_invisible) {
        text.replace(is_invisible, "").into()
    } else {
        text
    }
}

pub fn strip(s: &str) -> &str {
    s.trim_matches(is_space)
}
