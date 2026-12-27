//! Python string semantics that differ from Rust's.

/// Characters `str.strip()` and `\s` treat as space: Unicode whitespace plus
/// four ASCII separators.
pub fn is_space(c: char) -> bool {
    c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
}

pub fn strip(s: &str) -> &str {
    s.trim_matches(is_space)
}
