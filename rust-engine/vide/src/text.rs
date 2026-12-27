//! Python string semantics that differ from Rust's.

/// Characters `str.strip()` and `\s` treat as space: Unicode whitespace plus
/// four ASCII separators.
pub fn is_space(c: char) -> bool {
    c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
}

pub fn strip(s: &str) -> &str {
    s.trim_matches(is_space)
}

/// `len(s) <= max`, without walking a long string to its end.
pub fn at_most(s: &str, max: usize) -> bool {
    s.len() <= max || s.chars().take(max + 1).count() <= max
}
