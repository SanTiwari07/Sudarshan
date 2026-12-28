//! What an app's decoded resource files say, besides the UI itself.
use regex::bytes::{Regex, RegexBuilder};
use serde::Serialize;
use std::{collections::HashSet, path::Path, sync::LazyLock};

const MAX_FILES: usize = 20;
const MAX_STRINGS: usize = 50;
const MAX_PER_FILE: usize = 5;
const MAX_COLORS: usize = 1000;

static COLOR: LazyLock<Regex> = LazyLock::new(|| Regex::new("#[0-9A-Fa-f]{6,8}").unwrap());
/// The first rule that matches a file is the one reported for it.
static SUSPICIOUS: LazyLock<[Regex; 4]> = LazyLock::new(|| {
    [
        r"https?://[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}",
        r"https?://(?:[a-z0-9\-]+\.)+(?:top|xyz|ru|tk|pw|cc)\b",
        r"accessibilityservice|android\.permission\.SEND_SMS",
        r"TYPE_APPLICATION_OVERLAY|SYSTEM_ALERT_WINDOW",
    ]
    .map(|rule| {
        RegexBuilder::new(rule)
            .case_insensitive(true)
            .unicode(false)
            .build()
            .unwrap()
    })
});

/// The facts of one file. `Default` for a file with nothing to report.
#[derive(Default)]
pub struct File {
    /// Path from the root of the decoded app, with `/` between folders.
    pub path: String,
    one_letter_name: bool,
    suspicious: Vec<String>,
    colors: Vec<String>,
}

#[derive(Debug, Default, PartialEq, Serialize)]
pub struct Facts {
    /// Names of one letter are a sign of an obfuscator.
    pub obfuscated_count: usize,
    pub suspicious_files: Vec<String>,
    pub suspicious_strings: Vec<String>,
    /// As written, in path order.
    pub colors: Vec<String>,
}

pub fn has_text(extension: &str) -> bool {
    matches!(extension, "xml" | "txt" | "json" | "properties")
}

impl File {
    /// Roughly the memory this takes.
    pub fn size(&self) -> usize {
        let strings = self.colors.iter().chain(&self.suspicious);
        self.path.len() + strings.map(|s| s.len() + 48).sum::<usize>()
    }
}

pub fn inspect(path: String, data: &[u8]) -> File {
    let name = Path::new(&path);
    let extension = name.extension().and_then(|e| e.to_str()).unwrap_or("");
    let extension = &*extension.to_ascii_lowercase();
    let stem = name.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    let one_letter_name = stem.chars().count() == 1 && matches!(extension, "xml" | "png" | "jpg");
    let mut suspicious = vec![];
    if has_text(extension)
        && let Some(rule) = SUSPICIOUS.iter().find(|rule| rule.is_match(data))
    {
        suspicious = matches(rule, data).take(MAX_PER_FILE).collect();
    }
    let mut colors = vec![];
    if extension == "xml" {
        colors = unique(matches(&COLOR, data), MAX_COLORS);
    }
    File {
        path,
        one_letter_name,
        suspicious,
        colors,
    }
}

fn matches<'a>(rule: &'a Regex, data: &'a [u8]) -> impl Iterator<Item = String> + 'a {
    rule.find_iter(data)
        .map(|m| String::from_utf8_lossy(m.as_bytes()).into_owned())
}

fn unique(items: impl Iterator<Item = String>, limit: usize) -> Vec<String> {
    let mut seen = HashSet::new();
    items
        .filter(|item| seen.insert(item.clone()))
        .take(limit)
        .collect()
}

pub fn combine(mut files: Vec<File>) -> Facts {
    files.sort_by(|a, b| a.path.split('/').cmp(b.path.split('/')));
    Facts {
        obfuscated_count: files.iter().filter(|f| f.one_letter_name).count(),
        suspicious_files: files
            .iter()
            .filter(|f| !f.suspicious.is_empty())
            .map(|f| f.path.clone())
            .take(MAX_FILES)
            .collect(),
        suspicious_strings: unique(
            files
                .iter_mut()
                .flat_map(|f| std::mem::take(&mut f.suspicious)),
            MAX_STRINGS,
        ),
        colors: unique(files.into_iter().flat_map(|f| f.colors), MAX_COLORS),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn facts_are_sorted_and_unique() {
        let file = |path: &str, data: &str| inspect(path.into(), data.as_bytes());
        let facts = combine(vec![
            file(
                "res/xml-v2/b.xml",
                "#FF1b4aa0 #FF1b4aa0 #12345 HTTP://1.2.3.4/x",
            ),
            file(
                "res/xml/a.xml",
                "#abcdef http://pay.example.xyz/ android.permission.send_sms",
            ),
            file("res/raw/note.txt", "#111111 http://1.2.3.4"),
            file("res/raw/x.png", "http://9.9.9.9"),
        ]);
        assert_eq!(
            facts,
            Facts {
                obfuscated_count: 3,
                suspicious_files: vec![
                    "res/raw/note.txt".into(),
                    "res/xml/a.xml".into(),
                    "res/xml-v2/b.xml".into()
                ],
                suspicious_strings: vec![
                    "http://1.2.3.4".into(),
                    "http://pay.example.xyz".into(),
                    "HTTP://1.2.3.4".into()
                ],
                colors: vec!["#abcdef".into(), "#FF1b4aa0".into()],
            }
        );
    }
}
