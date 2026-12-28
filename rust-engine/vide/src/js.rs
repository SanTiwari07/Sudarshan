//! UI text and element names from minified JavaScript. `vide/js_bundle.py`
//! explains what bundlers do to both.
use crate::text::{displayed, is_invisible, is_space, strip};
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

/// One escape after its backslash: what it stands for, and its length.
fn escape(rest: &[u8]) -> Option<(u32, usize)> {
    let hex = |digits: &[u8]| {
        std::str::from_utf8(digits)
            .ok()
            .filter(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_hexdigit()))
            .and_then(|d| u32::from_str_radix(d, 16).ok())
    };
    match *rest.first()? {
        b'x' => Some((hex(rest.get(1..3)?)?, 3)),
        b'u' if rest.get(1) == Some(&b'{') => {
            let zeros = rest[2..].iter().take_while(|&&b| b == b'0').count();
            let digits = rest[2 + zeros..]
                .iter()
                .take(7)
                .take_while(|b| b.is_ascii_hexdigit())
                .count();
            let end = 2 + zeros + digits;
            if zeros + digits == 0 || digits > 6 || rest.get(end) != Some(&b'}') {
                return None;
            }
            Some((hex(&rest[2 + zeros..end]).unwrap_or(0), end + 1))
        }
        b'u' => Some((hex(rest.get(1..5)?)?, 5)),
        first @ b'0'..=b'7' => {
            let most = if first < b'4' { 3 } else { 2 };
            let digits = rest
                .iter()
                .take(most)
                .take_while(|b| (b'0'..=b'7').contains(b));
            let (code, n) = digits.fold((0, 0), |(v, n), b| (v * 8 + u32::from(b - b'0'), n + 1));
            Some((code, n))
        }
        _ => None,
    }
}

/// The script with every escape replaced by what it shows: `"\x53BI"` is `"SBI"`.
/// An escaped backslash stays, and so do the places where strings end.
pub fn plain(script: &str) -> Cow<'_, str> {
    let b = script.as_bytes();
    let Some(mut at) = script.find('\\') else {
        return displayed(script.into());
    };
    let mut out = String::with_capacity(script.len());
    let mut done = 0;
    loop {
        out.push_str(&script[done..at]);
        at += 1;
        let code = if let Some((mut code, n)) = escape(&b[at..]) {
            at += n;
            if (0xd800..0xdc00).contains(&code)
                && b.get(at) == Some(&b'\\')
                && b.get(at + 1) == Some(&b'u')
                && let Some((low @ 0xdc00..0xe000, n)) = escape(&b[at + 1..])
            {
                code = 0x10000 + ((code & 0x3ff) << 10) + (low & 0x3ff);
                at += 1 + n;
            }
            Some(code)
        } else if let Some(c) = script[at..].chars().next() {
            at += c.len_utf8();
            match c {
                '\\' => {
                    out.push_str("\\\\");
                    None
                }
                'b' => None,
                'f' | 'n' | 'r' | 't' | 'v' => Some(0x20),
                // The string goes on in the next line.
                '\r' => {
                    at += usize::from(b.get(at) == Some(&b'\n'));
                    None
                }
                '\n' | '\u{2028}' | '\u{2029}' => None,
                _ => Some(c as u32),
            }
        } else {
            out.push('\\');
            None
        };
        // A quote or a backslash would change where the string ends.
        match code.map(|code| (code, char::from_u32(code))) {
            None => {}
            Some((_, Some('\''))) => out.push('’'),
            Some((_, Some('"' | '`' | '\\'))) => out.push(' '),
            Some((_, Some(c))) if is_invisible(c) => {}
            Some((_, Some(c))) => out.push(if is_space(c) { ' ' } else { c }),
            Some((code, None)) if code < 0x110000 => out.push(' '), // half a pair
            Some(_) => {}
        }
        done = at;
        match script[at..].find('\\') {
            Some(n) => at += n,
            None => break,
        }
    }
    out.push_str(&script[done..]);
    match displayed(out.into()) {
        Cow::Borrowed(s) => Cow::Owned(s.to_owned()),
        owned => owned,
    }
}

const BEFORE_REGEX: [&str; 15] = [
    "return",
    "typeof",
    "case",
    "in",
    "of",
    "do",
    "else",
    "void",
    "delete",
    "instanceof",
    "new",
    "throw",
    "yield",
    "await",
    "extends",
];

/// The same literals, found by reading the script as JavaScript: comments and
/// regular expressions are passed over, and `${}` is read as code.
///
/// Those are where the simple scan below loses its place: `/*"`'*/` in front of
/// the app's code made it read every label as code and the code as labels. This
/// scan in turn can take a division for a regular expression, so both are used.
fn code_literals<'a>(text: &'a str, mut emit: impl FnMut(&'a str)) {
    let b = text.as_bytes();
    let find = |from: usize, needle: &str| {
        b[from.min(b.len())..]
            .windows(needle.len())
            .position(|w| w == needle.as_bytes())
            .map(|n| from + n)
    };
    let (mut i, mut regex_next, mut in_template) = (0, true, false);
    let mut no_regex_before = 0;
    // One for every open brace: does it close a `${`?
    let mut braces = vec![];
    while i < b.len() {
        if in_template {
            let mut j = i;
            while j < b.len() && b[j] != b'`' && !b[j..].starts_with(b"${") {
                j += if b[j] == b'\\' { 2 } else { 1 };
            }
            let Some(&end) = b.get(j) else { return };
            emit(&text[i..j]);
            in_template = false;
            regex_next = end != b'`';
            i = j + 1;
            if regex_next {
                braces.push(true);
                i += 1;
            }
            continue;
        }
        let c = b[i];
        match c {
            b'/' if b.get(i + 1) == Some(&b'*') => {
                i = find(i + 2, "*/").map_or(b.len(), |n| n + 2);
                continue;
            }
            b'/' if b.get(i + 1) == Some(&b'/') => {
                let line = |c| matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}');
                i = text[i..].find(line).map_or(b.len(), |n| i + n);
                continue;
            }
            b'/' if regex_next && i >= no_regex_before => {
                let (mut j, mut in_class) = (i + 1, false);
                while j < b.len() && !matches!(b[j], b'\n' | b'\r') && (in_class || b[j] != b'/') {
                    match b[j] {
                        b'\\' => j += 1,
                        b'[' => in_class = true,
                        b']' => in_class = false,
                        _ => {}
                    }
                    j += 1;
                }
                if b.get(j) == Some(&b'/') {
                    i = j;
                    regex_next = false;
                } else {
                    no_regex_before = j;
                }
            }
            b'"' | b'\'' => {
                let mut j = i + 1;
                while j < b.len() && b[j] != c && b[j] != b'\n' {
                    if b[j] == b'\\' {
                        j += if b[j + 1..].starts_with(b"\r\n") {
                            2
                        } else {
                            1
                        };
                    }
                    j += 1;
                }
                if b.get(j) == Some(&c) {
                    emit(&text[i + 1..j]);
                }
                regex_next = false;
                i = j;
            }
            b'`' => in_template = true,
            b'{' => {
                braces.push(false);
                regex_next = true;
            }
            b'}' => {
                in_template = braces.pop() == Some(true);
                regex_next = true;
            }
            b')' | b']' => regex_next = false,
            _ if c.is_ascii_whitespace() || c == 0xb => {}
            _ if c.is_ascii_alphanumeric() || matches!(c, b'_' | b'$') || c >= 0x80 => {
                let word =
                    |c: &u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'$') || *c >= 0x80;
                let n = b[i..].iter().take_while(|c| word(c)).count();
                regex_next = BEFORE_REGEX.iter().any(|w| w.as_bytes() == &b[i..i + n]);
                i += n;
                continue;
            }
            _ => regex_next = true,
        }
        i += 1;
    }
}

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
                    b'\\' if b[cursor + 1..].starts_with(b"\r\n") => cursor += 3,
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
pub fn ui_strings(bundle: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut found = vec![];
    let mut add = |literal: &str| {
        if found.len() < MAX_STRINGS
            && let Some(text) = label(literal)
            && is_ui(&text)
            && seen.insert(text.to_ascii_lowercase())
        {
            found.push(text.into_owned());
        }
    };
    literals(&plain(bundle)).for_each(&mut add);
    code_literals(bundle, |raw| add(&plain(raw)));
    found
}

pub fn tags(bundle: &str) -> Vec<String> {
    TAG.captures_iter(&plain(bundle))
        .take(MAX_TAGS)
        .map(|c| c[1].to_owned())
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
            ["Login", "Available Balance", "Pay ₹ 500", "It’s"]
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
    fn escapes_show_what_a_page_shows() {
        for (script, shown) in [
            (
                r"\x53BI \u{0000053}BI \u0053BI \123BI \u{53}BI",
                "SBI SBI SBI SBI SBI",
            ),
            (r"S\u{db40}\u{dd00}B\udb40\u{dd00}B\u{db40}\udd00I", "SBBI"),
            (
                r"S\0BI S\u0000BI S\bBI S\x07BI S\u070fBI",
                "SBI SBI SBI SBI SBI",
            ),
            (r"a\nb\tc", "a b c"),
            ("S\\\nB\\\r\nI\\", "SBI\\"),
            (r#"It\'s \"a\" \`b\` \u0022c"#, "It’s  a   b   c"),
            (
                r"\\x53 \u{1100000}x \u{110000}y \ud83dz \ud83d\ude00",
                r"\\x53 u{1100000}x y  z 😀",
            ),
            (r"\xZZ \u12 \u{} \é", "xZZ u12 u{} é"),
        ] {
            assert_eq!(plain(script), shown, "{script}");
        }
    }

    #[test]
    fn comments_and_patterns_do_not_hide_labels() {
        for start in [
            "/*\"`'*/",
            "// it's `\n",
            "x=/[\"`']/g;",
            "x=a?/\"/:1;",
            "return/['/`]/;",
            "x=(a)/2;`'${b?\"\":`\"`}`;",
            "x=1/2/3;",
            "/* open */x=/[/*]\"/;",
            "/*\"`'*/x=\"a \\\r\nb\";",
        ] {
            let script = format!("{start}t={{a:\"SBI Login\",b:`Enter MPIN`,c:'User ID'}}");
            let found = ui_strings(&script);
            for wanted in ["SBI Login", "Enter MPIN", "User ID"] {
                assert!(found.iter().any(|f| f == wanted), "{start} {found:?}");
            }
        }
        for script in ["x=\"SBI \\\r\nLogin\"", "/*\"`'*/x='SBI \\\r\nLogin'"] {
            assert_eq!(ui_strings(script), ["SBI Login"], "{script}");
        }
        assert_eq!(
            ui_strings("`Welcome ${n?`to SBI`:\"Sign In\"} Again`"),
            ["Welcome", "to SBI", "Sign In", "Again"]
        );
    }

    #[test]
    fn hostile_scripts_take_linear_time() {
        for piece in [
            "/[", "\\a", "${", "`${", "/*", "'", "\"\n", "/", "}", "return/", "\\u{0",
        ] {
            ui_strings(&piece.repeat(2_000_000));
        }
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
