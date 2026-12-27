//! Colours used anywhere in an app's decoded resources.
use rayon::prelude::*;
use regex::bytes::Regex;
use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
    sync::LazyLock,
};

static COLOR: LazyLock<Regex> = LazyLock::new(|| Regex::new("#[0-9A-Fa-f]{6,8}").unwrap());

fn xml_files(root: &Path) -> Vec<PathBuf> {
    let mut found = vec![];
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
            // Links are not followed: a decoded app has none.
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            let path = entry.path();
            if kind.is_dir() {
                pending.push(path);
            } else if kind.is_file() && path.extension().is_some_and(|e| e == "xml") {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

/// Each colour once, as written. A file that cannot be read is skipped.
pub fn colors(root: &Path) -> Vec<String> {
    let files: Vec<Vec<String>> = xml_files(root)
        .par_iter()
        .map(|path| {
            let bytes = fs::read(path).unwrap_or_default();
            COLOR
                .find_iter(&bytes)
                .map(|m| String::from_utf8_lossy(m.as_bytes()).into_owned())
                .collect()
        })
        .collect();
    let mut seen = HashSet::new();
    files
        .into_iter()
        .flatten()
        .filter(|color| seen.insert(color.clone()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn colors_come_once_in_path_order() {
        let root = std::env::temp_dir().join(format!("sudarshan-res-{}", std::process::id()));
        fs::create_dir_all(root.join("layout")).unwrap();
        fs::write(root.join("layout/b.xml"), "#FF1b4aa0 #FF1b4aa0 #12345").unwrap();
        fs::write(root.join("layout/a.xml"), b"\xff#abcdef").unwrap();
        fs::write(root.join("layout/c.txt"), "#000000").unwrap();
        let found = colors(&root);
        fs::remove_dir_all(&root).unwrap();
        assert_eq!(found, ["#abcdef", "#FF1b4aa0"]);
        assert!(colors(&root).is_empty());
    }
}
