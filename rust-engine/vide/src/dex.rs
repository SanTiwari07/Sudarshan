//! Banking labels from the DEX constant pool, for apps whose layouts are
//! empty. `vide/dex_strings.py` explains every rule and why it is needed.
use crate::text::{is_space, strip};
use regex::{Regex, RegexBuilder};
use std::{borrow::Cow, collections::HashSet, fs, path::Path, sync::LazyLock};

const MAX_DEX_BYTES: u64 = 64 << 20;
const MAX_STRINGS: usize = 400_000;
const MAX_BYTES: usize = 512;

/// A Python pattern: there, `\s` includes four more ASCII separators.
fn pattern(source: &str, ignore_case: bool) -> Regex {
    RegexBuilder::new(&source.replace(r"\s", r"[\s\x1c-\x1f]"))
        .case_insensitive(ignore_case)
        .build()
        .unwrap()
}

const STRONG_WORDS: &str = r"\bm-?pin\b|\bupi\b|\bifsc\b|\botp\b|net\s*banking|user\s*id|customer\s*id|\bbeneficiary\b|\bpayee\b|\bpassbook\b|available\s+balance|account\s+balance|account\s+number|card\s+number|\bcvv\b|\bimps\b|\bneft\b|\brtgs\b|mobile\s*banking|internet\s*banking|fund\s*transfer|quick\s*transfer|pay\s*bills?|mini\s*statement|date\s+of\s+birth|registered\s+mobile";
static STRONG: LazyLock<Regex> = LazyLock::new(|| pattern(STRONG_WORDS, true));
static ONLY_STRONG: LazyLock<Regex> =
    LazyLock::new(|| pattern(&format!("^(?:{STRONG_WORDS})$"), true));
static WEAK: LazyLock<Regex> = LazyLock::new(|| {
    pattern(
        r"\bpin\b|\bpasscode\b|\bpassword\b|\blogin\b|\blog\s*in\b|\bsign\s*in\b|\bbalance\b|\baccount\b|\btransfer\b|\bdebit\b|\bcredit\b|\bstatement\b|\btransaction\b|\bremit\b|\bbank\b|mobile\s*number|\bdeposit\b|\bwithdraw\b|\bpayment\b",
        true,
    )
});
static FRAMEWORK: LazyLock<Regex> = LazyLock::new(|| {
    pattern(
        r"\b(?:fragment|lifecycle|listener|handler|receiver|observer|dispatcher|executor|callback|viewmodel|savedstate|parcel|binder|intent|activity|classloader|serializ|deserializ|superclass|nullpointer|illegalstate|illegalargument|unsupportedoperation|exception|stacktrace|debuggable|proguard|okhttp|retrofit|gson|sqlite|cursor|contentprovider|webviewclient|renderer|must\s+(?:be|call|not)|cannot\s+be|failed\s+to|unable\s+to|already\s+(?:been|registered|executing)|not\s+supported|\.java\b|\.kt\b|\(\)|getter|setter)",
        true,
    )
});
static NOT_UI: LazyLock<Regex> = LazyLock::new(|| {
    pattern(
        r"^[\[(]|^L[a-z]+/|^(?:android|java|javax|kotlin|okhttp3|com/|org/|dalvik)|[<>{};$\\]|^[a-z]+\.[a-z]+\.|^%[sd]|^(?:https?|content|file|data|blob):|^\.[a-zA-Z]|^#[0-9A-Fa-f]{3,8}$|^[A-Z][A-Z0-9]{2,}_|^[A-Z][a-z]+(?:-[A-Za-z]+)+\s*:|^[a-z',.\-]",
        false,
    )
});
static IDENTIFIER: LazyLock<Regex> = LazyLock::new(|| {
    pattern(
        r"^[A-Z0-9_]+$|^[a-z]+[A-Z]|^(?:[A-Z][a-z0-9]+){2,}$|_|/",
        false,
    )
});
static LETTERS: LazyLock<Regex> = LazyLock::new(|| pattern("[A-Za-z]{2}", false));

/// Text that Rust's case-insensitive patterns and `\b` read as Python's do.
/// Python ignores case for the Turkish i, and its words are made of letters,
/// numbers of any kind and `_`, but not of marks or circled letters.
fn like_python(text: &str) -> Cow<'_, str> {
    static NUMBER: LazyLock<Regex> = LazyLock::new(|| pattern(r"[\p{N}&&[^0-9]]", false));
    static NOT_WORD: LazyLock<Regex> = LazyLock::new(|| pattern(r"[\w&&[^\p{L}\p{N}_]]", false));
    if text.is_ascii() {
        return text.into();
    }
    let text = text.replace(['İ', 'ı'], "i");
    let text = NUMBER.replace_all(&text, "0");
    NOT_WORD.replace_all(&text, "\x01").into_owned().into()
}

/// 0 when the text is not a banking label, 2 when only a bank would say it.
fn strength(text: &str) -> u8 {
    if !(3..=48).contains(&text.chars().take(49).count())
        || !LETTERS.is_match(text)
        || NOT_UI.is_match(text)
    {
        return 0;
    }
    let folded = like_python(text);
    let strong = STRONG.is_match(&folded);
    if !strong && !WEAK.is_match(&folded) || FRAMEWORK.is_match(&folded) {
        return 0;
    }
    if !text.contains(is_space)
        && IDENTIFIER.is_match(text)
        && !(text.chars().count() <= 8 && ONLY_STRONG.is_match(&folded))
    {
        return 0;
    }
    1 + u8::from(strong)
}

fn word(b: &[u8], at: usize) -> Option<usize> {
    let bytes = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?) as usize)
}

/// Position after a ULEB128 number of at most five bytes.
fn after_uleb(b: &[u8], at: usize) -> usize {
    let length = b[at..].iter().take(5).position(|x| x & 0x80 == 0);
    at + length.map_or((b.len() - at).min(5), |n| n + 1)
}

/// Offsets of the string table, or None when the header is not usable.
fn table(b: &[u8]) -> Option<&[u8]> {
    if b.len() < 0x70 || !b.starts_with(b"dex\n") {
        return None;
    }
    let count = word(b, 0x38)?;
    let start = word(b, 0x3c)?;
    if count == 0 || count > MAX_STRINGS {
        return None;
    }
    b.get(start..start.checked_add(4 * count)?)
}

fn visit<'a>(b: &'a [u8], mut found: impl FnMut(&'a str)) {
    let Some(table) = table(b) else {
        for run in b.split(|c| !(0x20..=0x7e).contains(c)) {
            for part in run.chunks(64).filter(|part| part.len() >= 4) {
                found(std::str::from_utf8(part).unwrap_or_default());
            }
        }
        return;
    };
    for entry in table.as_chunks::<4>().0 {
        let at = u32::from_le_bytes(*entry) as usize;
        if at >= b.len() {
            continue;
        }
        let data = &b[after_uleb(b, at)..];
        // Only look as far as a label can reach: thousands of entries may
        // point into one region that never ends.
        let end = data.iter().take(MAX_BYTES + 1).position(|&c| c == 0);
        if let Some(text) = end.and_then(|end| std::str::from_utf8(&data[..end]).ok()) {
            found(text);
        }
    }
}

/// Distinct labels, distinctive ones first, otherwise in constant-pool order.
pub fn labels(files: &[impl AsRef<Path>], limit: usize) -> Vec<String> {
    let mut kept = [vec![], vec![]];
    let mut seen = HashSet::new();
    for path in files {
        let small = fs::metadata(path).is_ok_and(|m| m.len() <= MAX_DEX_BYTES);
        let Some(bytes) = small.then(|| fs::read(path).ok()).flatten() else {
            continue;
        };
        visit(&bytes, |raw| {
            let text = strip(raw);
            let strength = strength(text);
            if strength > 0 && seen.insert(text.to_lowercase()) {
                kept[usize::from(2 - strength)].push(text.to_owned());
            }
        });
    }
    let mut out = kept.concat();
    out.truncate(limit);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dex(count: usize, strings: &[&[u8]]) -> Vec<u8> {
        let mut b = vec![0; 0x70 + 4 * count];
        b[..4].copy_from_slice(b"dex\n");
        b[0x38..0x3c].copy_from_slice(&(count as u32).to_le_bytes());
        b[0x3c..0x40].copy_from_slice(&0x70u32.to_le_bytes());
        let mut offsets = vec![];
        for s in strings {
            offsets.push(b.len() as u32);
            b.push(s.len() as u8 & 0x7f);
            b.extend(*s);
            b.push(0);
        }
        for i in 0..count {
            b[0x70 + 4 * i..0x74 + 4 * i]
                .copy_from_slice(&offsets[i % offsets.len()].to_le_bytes());
        }
        b
    }
    fn all(b: &[u8]) -> Vec<&str> {
        let mut out = vec![];
        visit(b, |s| out.push(s));
        out
    }

    #[test]
    fn label_strength() {
        for (text, expected) in [
            ("Enter MPIN", 2),
            ("UPI", 2),
            ("Login", 1),
            ("Settings", 0),
            ("ACCOUNT_STATUS_API", 0),
            ("Failed to load account", 0),
            ("login failed", 0),
            ("PİN code", 1),
            ("OTP²", 0),
            ("OTP\u{301}", 2),
        ] {
            assert_eq!(strength(text), expected, "{text}");
        }
    }

    #[test]
    fn strings_come_from_the_table() {
        let b = dex(3, &[b"Login", b"\xff", b"UPI"]);
        assert_eq!(all(&b), ["Login", "UPI"]);
        assert_eq!(
            all(b"\0Login\x01UPI\x02Enter MPIN"),
            ["Login", "Enter MPIN"]
        );
    }

    #[test]
    fn many_entries_in_one_endless_string() {
        let b = dex(MAX_STRINGS, &[&vec![b'A'; 32 << 20]]);
        assert!(all(&b).is_empty());
    }

    #[test]
    fn truncated_files_do_not_panic() {
        let b = dex(3, &[b"Login", b"UPI"]);
        for end in 0..b.len() {
            all(&b[..end]);
        }
    }
}
