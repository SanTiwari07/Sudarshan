//! Network and bank indicators from the DEX string pool. The Androguard
//! fallback applies the same rules in `apk_analyzer._scan_strings`.
use crate::archive::MB;
use anyhow::{Result, ensure};
use regex::Regex;
use serde::Serialize;
use std::collections::HashSet;

/// Left in ordinary apps by AndroidX, Kotlin and Chromium.
const FRAMEWORK_HOSTS: [&str; 9] = [
    "*",
    "schemas.android.com",
    "developer.android.com",
    "issuetracker.google.com",
    "crbug.com",
    "youtrack.jetbrains.com",
    "ssl.gstatic.com",
    "www.w3.org",
    "xmlpull.org",
];

#[derive(Default, Serialize)]
pub struct Indicators {
    pub urls_ips: Vec<String>,
    pub bank_packages: Vec<String>,
    /// First 50 matches of either kind, in string-pool order.
    pub fired: Vec<String>,
}

/// Python's `\w`, which unlike Rust's excludes combining marks.
fn word(c: char, class: &Regex) -> bool {
    if c.is_ascii() {
        c.is_ascii_alphanumeric() || c == '_'
    } else {
        class.is_match(c.encode_utf8(&mut [0; 4]))
    }
}

/// Four dot-separated groups of one to three digits, on word boundaries.
fn has_ip(s: &str, class: &Regex) -> bool {
    let b = s.as_bytes();
    if b.iter().filter(|&&c| c == b'.').count() < 3 {
        return false;
    }
    (0..b.len()).any(|start| {
        if !b[start].is_ascii_digit()
            || s[..start]
                .chars()
                .next_back()
                .is_some_and(|c| word(c, class))
        {
            return false;
        }
        let mut p = start;
        for group in 0..4 {
            let digits = b[p..].iter().take_while(|c| c.is_ascii_digit()).count();
            if !(1..=3).contains(&digits) {
                return false;
            }
            p += digits;
            if group < 3 {
                if b.get(p) != Some(&b'.') {
                    return false;
                }
                p += 1;
            }
        }
        !s[p..].chars().next().is_some_and(|c| word(c, class))
    })
}

/// `package` occurs in `s` as a package name: a longer identifier on either
/// side means a different package, but a following `.` is a subpackage.
fn matches_package(s: &str, package: &str, class: &Regex) -> bool {
    s.match_indices(package).any(|(at, _)| {
        !s[at + package.len()..]
            .chars()
            .next()
            .is_some_and(|c| word(c, class))
            && !s[..at]
                .chars()
                .next_back()
                .is_some_and(|c| c == '.' || word(c, class))
    })
}

pub fn scan<'a>(
    strings: impl Iterator<Item = &'a String>,
    packages: &[String],
) -> Result<Indicators> {
    let url = Regex::new(r"https?://[!$-_a-z]+")?;
    let class = Regex::new(r"[\p{L}\p{N}]")?;
    let mut out = Indicators::default();
    let mut seen = HashSet::new();
    let mut fired = HashSet::new();
    let mut size = 0;
    let mut fire = |s: &str, list: &mut Vec<String>| {
        if list.len() < 50 && fired.insert(s.to_owned()) {
            list.push(s.to_owned());
        }
    };
    for s in strings {
        let count = out.urls_ips.len();
        // A string has at most as many characters as bytes.
        if s.len() < 256 || s.chars().take(256).count() < 256 {
            let mut found = url.find_iter(s).peekable();
            if found.peek().is_some() {
                for m in found {
                    let u = m.as_str().trim_end_matches(['.', ',', ')']);
                    let host = u.split('/').nth(2).unwrap_or_default();
                    let host = host.split(':').next().unwrap_or_default();
                    if !FRAMEWORK_HOSTS.contains(&host.to_ascii_lowercase().as_str())
                        && seen.insert(u.to_owned())
                    {
                        out.urls_ips.push(u.into());
                        fire(u, &mut out.fired);
                    }
                }
            } else if has_ip(s, &class) && seen.insert(s.clone()) {
                out.urls_ips.push(s.clone());
                fire(s, &mut out.fired);
            }
        }
        size += out.urls_ips[count..].iter().map(String::len).sum::<usize>();
        ensure!(size <= 16 * MB, "indicator limit");
        if !s.contains("com.") && !s.contains("in.org.") {
            continue;
        }
        for package in packages {
            if matches_package(s, package, &class) {
                if !out.bank_packages.contains(package) {
                    out.bank_packages.push(package.clone());
                }
                if s.chars().take(100).count() < 100 {
                    fire(s, &mut out.fired);
                }
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(strings: &[&str]) -> Indicators {
        let strings: Vec<_> = strings.iter().map(|s| s.to_string()).collect();
        scan(strings.iter(), &["com.sbi".into(), "com.boi".into()]).unwrap()
    }

    #[test]
    fn framework_text_is_not_an_indicator() {
        let r = run(&[
            "http://schemas.android.com/apk/res/android",
            "http://*/*",
            "See https://crbug.com/388824130 for more info.",
        ]);
        assert!(r.urls_ips.is_empty() && r.fired.is_empty());
    }

    #[test]
    fn urls_are_cut_out_of_prose_and_deduplicated() {
        let r = run(&[
            "send to https://evil.example.net/gate.php now",
            "(https://evil.example.net/gate.php).",
            "https://crbug.com.evil.example.net/x",
            "203.0.113.9",
        ]);
        assert_eq!(
            r.urls_ips,
            [
                "https://evil.example.net/gate.php",
                "https://crbug.com.evil.example.net/x",
                "203.0.113.9"
            ]
        );
    }

    #[test]
    fn addresses_need_word_boundaries() {
        for good in ["1.2.3.4", "x 10.0.0.255:80", "1.2.3.4.5", "v.1.2.3.4"] {
            assert_eq!(run(&[good]).urls_ips, [good]);
        }
        for bad in ["1.2.3", "v1.2.3.4", "1.2.3.4567", "1.2.3.4é", "1..2.3.4"] {
            assert!(run(&[bad]).urls_ips.is_empty(), "{bad}");
        }
    }

    #[test]
    fn packages_need_component_boundaries() {
        let r = run(&["com.sbi.lotusintouch", "com.sbidiagnostics", "mycom.boi"]);
        assert_eq!(r.bank_packages, ["com.sbi"]);
        assert_eq!(r.fired, ["com.sbi.lotusintouch"]);
        assert_eq!(run(&["com.sbix com.sbi/.Main"]).bank_packages, ["com.sbi"]);
    }

    #[test]
    fn long_strings_are_skipped_by_characters_not_bytes() {
        let url = "https://a.example/";
        assert_eq!(
            run(&[&format!("{url} {}", "é".repeat(200))]).urls_ips,
            [url]
        );
        assert!(
            run(&[&format!("{url} {}", "x".repeat(300))])
                .urls_ips
                .is_empty()
        );
    }
}
