//! UI text and element names from minified JavaScript. `vide/js_bundle.py`
//! explains what bundlers do to both.
use crate::text::{is_space, strip};
use regex::Regex;
use std::{borrow::Cow, collections::HashSet, sync::LazyLock};

const MAX_STRINGS: usize = 200_000;
const MAX_TAGS: usize = 400;
/// 60 characters of up to four bytes each. `PROSE` counts them.
const MAX_BYTES: usize = 240;

/// `jsx(`div`, ...)`, `createElement("div", ...)` and `(0,j.jsx)(`div`, ...)`.
static TAG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?:jsxs?|createElement)[\s\x1c-\x1f]*\)?[\s\x1c-\x1f]*\([\s\x1c-\x1f]*[`"']([a-z][a-z0-9]{0,9})[`"']"#,
    )
    .unwrap()
});
static PROSE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9 &?!.,'’()/₹%+-]{2,60}$").unwrap());
static LETTERS: LazyLock<Regex> = LazyLock::new(|| Regex::new("[A-Za-z]{2}").unwrap());
/// Identifiers, paths, dimensions, MIME types and other code.
static CODE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^[a-z]+[A-Z]|[{}()\[\];<>$\\]|^[./#@]|^[0-9]+(?:px|rem|em|%|vh|vw|s|ms)$|^(?:use|application|text)/|^-{1,2}[a-z]|^[A-Z_]{2,}$|^(?:https?|data|blob):",
    )
    .unwrap()
});

/// Every string and template literal, keeping quote pairing aligned.
///
/// Linear in the input. When a quote has no partner, the scan for it has
/// already passed every later quote of that kind up to where it stopped, and
/// each of those was escaped. Scanning from one of them would stop at the same
/// place, so they are skipped. Without that, a bundle of escaped quotes takes
/// quadratic time.
fn literals(text: &str) -> impl Iterator<Item = &str> {
    let b = text.as_bytes();
    let mut index = 0;
    let mut dead = [0; 3];
    std::iter::from_fn(move || {
        while index < b.len() {
            let quote = b[index];
            let Some(kind) = b"`\"'".iter().position(|&q| q == quote) else {
                index += 1;
                continue;
            };
            if index < dead[kind] {
                index += 1;
                continue;
            }
            let start = index + 1;
            let mut cursor = start;
            while cursor < b.len() {
                match b[cursor] {
                    // Skips one character, which may be longer than a byte.
                    b'\\' => {
                        cursor += 1 + text[cursor + 1..].chars().next().map_or(1, char::len_utf8)
                    }
                    c if c == quote => break,
                    b'\n' if quote != b'`' => break,
                    _ => cursor += 1,
                }
            }
            if b.get(cursor) == Some(&quote) {
                index = cursor + 1;
                return Some(&text[start..cursor]);
            }
            dead[kind] = cursor;
            index += 1;
        }
        None
    })
}

/// The text as a page shows it: each run of spaces and line breaks is one space.
/// Nothing if it is longer than a label.
fn label(raw: &str) -> Option<Cow<'_, str>> {
    let mut words = raw.split(is_space).filter(|w| !w.is_empty());
    let text = strip(raw);
    if text.len() <= MAX_BYTES
        && !text.contains(|c| is_space(c) && c != ' ')
        && !text.contains("  ")
    {
        return Some(text.into());
    }
    let mut out = String::from(words.next()?);
    for word in words {
        if out.len() + word.len() >= MAX_BYTES {
            return None;
        }
        out.push(' ');
        out.push_str(word);
    }
    Some(out.into())
}

fn is_ui(text: &str) -> bool {
    text.len() >= 3
        && PROSE.is_match(text)
        && LETTERS.is_match(text)
        && !CODE.is_match(text)
        && (text.starts_with(|c: char| c.is_ascii_uppercase()) || text.contains(' '))
}

/// Human-readable labels, first spelling of each.
pub fn ui_strings(bundle: &str) -> Vec<Cow<'_, str>> {
    let mut seen = HashSet::new();
    literals(bundle)
        .filter_map(label)
        .filter(|text| is_ui(text) && seen.insert(text.to_ascii_lowercase()))
        .take(MAX_STRINGS)
        .collect()
}

pub fn tags(bundle: &str) -> Vec<&str> {
    TAG.captures_iter(bundle)
        .take(MAX_TAGS)
        .map(|c| c.get(1).unwrap().as_str())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_survive_and_code_does_not() {
        let bundle = r#"a=`Login`,b="Available Balance",c='flex',d="useState",e="/home",
            f="LOGIN_KEY",g="12px",h="login",i="Pay ₹ 500",j="It\'s",k="Don’t share"#;
        assert_eq!(
            ui_strings(bundle),
            ["Login", "Available Balance", "Pay ₹ 500"]
        );
        assert_eq!(ui_strings("x='Don’t share'"), ["Don’t share"]);
        assert_eq!(
            ui_strings(&format!(
                "`YONO\n  SBI`,' Enter{}MPIN '",
                " \u{a0}".repeat(500)
            )),
            ["YONO SBI", "Enter MPIN"]
        );
    }

    #[test]
    fn pairing_survives_long_and_broken_literals() {
        let long = "x".repeat(5000);
        assert_eq!(ui_strings(&format!("`{long}\\``,`Sign In`")), ["Sign In"]);
        assert_eq!(ui_strings("a=`Login`,b=`unterminated"), ["Login"]);
        assert_eq!(ui_strings("'broken\n\"Sign In\""), ["Sign In"]);
        assert_eq!(literals(r"`\é`,'a','\").collect::<Vec<_>>(), [r"\é", "a"]);
        assert_eq!(literals("`a\\").count(), 0);
    }

    #[test]
    fn escaped_quotes_take_linear_time() {
        for quote in ["`", "\"", "'"] {
            let hostile = format!("{quote}{}", format!("\\{quote}").repeat(2_000_000));
            assert_eq!(literals(&hostile).count(), 0);
        }
        assert!(tags(&format!("jsx{}", " ".repeat(2_000_000))).is_empty());
    }

    #[test]
    fn compiled_elements() {
        assert_eq!(
            tags("(0,j.jsx)(`div`,{}),jsxs ( 'h1'),createElement(\"input\"),jsx(Foo)"),
            ["div", "h1", "input"]
        );
        assert_eq!(tags(&"jsx(`p`)".repeat(500)).len(), MAX_TAGS);
    }
}
