mod archive;
mod dex;
mod findings;
mod indicators;
mod ninepatch;
mod resources;
mod signing;
mod xml;
use anyhow::{Context, Result, bail, ensure};
use archive::*;
use rayon::prelude::*;
use regex::Regex;
use resources::Resources;
use serde::Serialize;
use serde_json::{Value, json};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeSet, HashSet},
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::ExitCode,
    sync::{
        LazyLock,
        atomic::{AtomicUsize, Ordering},
    },
};
use sudarshan_vide::resources as facts;

fn entropy(freq: impl Iterator<Item = u32>, n: usize) -> f64 {
    -freq
        .filter(|&x| x != 0)
        .map(|c| {
            let p = c as f64 / n as f64;
            p * p.log2()
        })
        .sum::<f64>()
}

fn is_page(path: &str) -> bool {
    let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    path.starts_with("assets/") && matches!(ext.as_str(), "html" | "htm" | "xhtml")
}

/// The text of an attribute: `&#46;`, `&#x2e;` and `&period;` are a dot.
fn unescape_html(value: &str) -> String {
    static REFERENCE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"&(?:#[xX]([0-9a-fA-F]+)|#([0-9]+)|([a-zA-Z]+));?").unwrap());
    REFERENCE
        .replace_all(value, |c: &regex::Captures| {
            let code = match (c.get(1), c.get(2)) {
                (Some(hex), _) => u32::from_str_radix(hex.as_str(), 16).ok(),
                (_, Some(number)) => number.as_str().parse().ok(),
                _ => None,
            };
            let named = match c.get(3).map_or("", |m| m.as_str()) {
                "amp" => Some('&'),
                "period" => Some('.'),
                "sol" => Some('/'),
                "lowbar" | "UnderBar" => Some('_'),
                "num" => Some('#'),
                "percnt" => Some('%'),
                "quest" => Some('?'),
                _ => None,
            };
            let shown = code.and_then(char::from_u32).or(named);
            shown.map_or_else(|| c[0].to_owned(), String::from)
        })
        .into_owned()
}

fn percent_decode(value: &str) -> String {
    let b = value.as_bytes();
    let mut out = vec![];
    let mut i = 0;
    while i < b.len() {
        let code = (b[i] == b'%')
            .then(|| b.get(i + 1..i + 3))
            .flatten()
            .filter(|d| d.iter().all(u8::is_ascii_hexdigit))
            .and_then(|d| u8::from_str_radix(std::str::from_utf8(d).ok()?, 16).ok());
        out.push(code.unwrap_or(b[i]));
        i += if code.is_some() { 3 } else { 1 };
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The file name in the `src` of every `<script>` in the page.
fn script_sources(page: &str) -> Vec<String> {
    static SCRIPT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)<script[\s/]").unwrap());
    // An attribute, whose quoted value may hold `>` and spaces, or the tag's end.
    static ATTRIBUTE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"[\s/]*(?:(>)|([^\s/>=]+|=)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>"'][^\s>]*)))?)"#,
        )
        .unwrap()
    });
    let mut found = vec![];
    let mut at = 0;
    while let Some(tag) = SCRIPT.find_at(page, at) {
        at = tag.end();
        while let Some(part) = ATTRIBUTE.captures_at(page, at) {
            at = part.get(0).unwrap().end();
            if part.get(1).is_some() {
                break;
            }
            if !part[2].eq_ignore_ascii_case("src") {
                continue;
            }
            let value = (3..6).find_map(|i| part.get(i)).map_or("", |v| v.as_str());
            let url = unescape_html(value);
            let path = url.split(['?', '#']).next().unwrap_or("").trim();
            if let Some(name) = percent_decode(path).rsplit('/').next()
                && !name.is_empty()
            {
                found.push(name.to_owned());
            }
        }
    }
    found
}

/// File names the app's own pages load as scripts. Those may end in anything.
fn page_scripts(files: &[Entry]) -> Result<HashSet<String>> {
    let found = files
        .par_iter()
        .filter(|e| is_page(e.name))
        .map(|e| Ok(script_sources(&String::from_utf8_lossy(&e.read()?))))
        .collect::<Result<Vec<_>>>()?;
    Ok(found.into_iter().flatten().collect())
}

fn decode(
    dir: &Path,
    files: &[Entry],
    res: &Resources,
    manifest: &str,
    min_sdk: usize,
) -> Result<facts::Facts> {
    // Never follow existing symlinks in a previous decode.
    fs::create_dir(dir).context("decode directory must be new")?;
    let total = AtomicUsize::new(manifest.len() + res.size());
    let charge = |n: usize| -> Result<()> {
        ensure!(
            total.fetch_add(n, Ordering::Relaxed) + n <= 256 * MB,
            "decode limit"
        );
        Ok(())
    };
    charge(0)?;
    write(dir, "AndroidManifest.xml", manifest.as_bytes())?;
    let mut found = res.write(dir)?;
    let read = |e: &Entry| -> Result<Vec<u8>> {
        charge(e.size)?;
        e.read()
    };
    // APKTool folds layouts that apply at the minimum SDK into the base
    // directory. Pick the highest applicable version before parallel writes.
    let mut selected = std::collections::HashMap::new();
    for (i, e) in files.iter().enumerate() {
        // Android goes by the resource table, so a layout may be stored under
        // any path. Keep the stored name only when it is in the right folder.
        let kind = |path: &str| path.split(['/', '-']).nth(1).map(str::to_owned);
        let ordinary = e.name.starts_with("res/") && e.name.matches('/').count() == 2;
        let path = match res.files.get(e.name) {
            _ if e.name.ends_with(".dex") => e.name,
            Some(real) if !ordinary || kind(real) != kind(e.name) => real,
            _ => e.name,
        };
        let mut name = path.to_owned();
        let mut version = 0;
        if path.starts_with("res/")
            && let Some((base, file)) = path.rsplit_once('/')
            && let Some((base, v)) = base.rsplit_once("-v")
            && let Ok(sdk) = v.parse::<usize>()
            && sdk <= min_sdk
        {
            name = format!("{base}/{file}");
            version = sdk;
        }
        // Already written from the resource table.
        if res.defines(path) || res.defines(&name) {
            continue;
        }
        let relocated = path != e.name;
        let Some(slot) = selected.get_mut(&name) else {
            selected.insert(name, (version, e, relocated));
            continue;
        };
        let (mut loser, mut moved) = (e, slot.2);
        if slot.0 < version {
            loser = slot.1;
            *slot = (version, e, relocated);
        }
        moved |= relocated;
        // One name for two stored files. A decoy may have the name of the layout
        // that the app shows, so keep both.
        if moved && name.starts_with("res/layout") {
            selected.insert(format!("{name}.{i}.xml"), (0, loser, moved));
        }
    }
    let scripts = page_scripts(files)?;
    let files = selected
        .par_iter()
        .map(|(path, (_, e, _))| -> Result<Option<facts::File>> {
            let Some((folder, name)) = path.rsplit_once('/') else {
                // The constant pool is the last source of labels.
                if path.starts_with("classes") && path.ends_with(".dex") && !res.has_label {
                    write(dir, path, &read(e)?)?;
                }
                return Ok(None);
            };
            let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
            if path.starts_with("assets/") {
                let web = is_page(path) || matches!(ext.as_str(), "css" | "js" | "mjs" | "json");
                // Whatever it is called, a file loaded as a script is one.
                let script =
                    scripts.contains(name) && !matches!(ext.as_str(), "js" | "mjs" | "json");
                if web || script {
                    let data = read(e)?;
                    if web {
                        write(dir, path, &data)?;
                    }
                    if script {
                        charge(data.len())?;
                        write(dir, &format!("{path}.js"), &data)?;
                    }
                }
                return Ok(None);
            }
            if !path.starts_with("res/") {
                return Ok(None);
            }
            // Only these are opened again. The rest is inspected in memory.
            let image = matches!(ext.as_str(), "png" | "webp" | "jpg");
            let keep = if image {
                matches!(
                    folder,
                    "res/drawable" | "res/drawable-hdpi" | "res/mipmap-hdpi"
                )
            } else {
                folder == "res/layout"
                    || folder.starts_with("res/layout-")
                    || folder.starts_with("res/values")
                        && matches!(name, "strings.xml" | "colors.xml")
            };
            let mut data = vec![];
            if keep || facts::has_text(&ext) {
                data = read(e)?;
                if ext == "xml" && data.starts_with(&[3, 0]) {
                    data = xml::decode(&data, res, false)?.0.into_bytes();
                    // A small binary file can expand into a very large one.
                    charge(data.len())?;
                } else if path.ends_with(".9.png")
                    && let Ok(png) = ninepatch::decode(&data)
                {
                    data = png;
                    charge(data.len())?;
                }
            }
            if keep {
                write(dir, path, &data)?;
            }
            let file = facts::inspect(path.clone(), &data);
            charge(file.size())?;
            Ok(Some(file))
        })
        .collect::<Result<Vec<_>>>()?;
    found.extend(files.into_iter().flatten());
    Ok(facts::combine(found))
}

#[derive(Default, Serialize)]
struct Scan {
    #[serde(flatten)]
    manifest: Value,
    sha256: String,
    sha1: String,
    dangerous_apis_found: BTreeSet<&'static str>,
    has_reflection: bool,
    obfuscation_score: f64,
    concealment_evidence: Vec<String>,
    string_count: usize,
    indicators: indicators::Indicators,
    class_findings: findings::Findings,
}
/// Decode resources when `dir` is given; scan bytecode when `full` is set.
fn analyze(bytes: &[u8], full: bool, dir: Option<&Path>, packages: &[String]) -> Result<Vec<u8>> {
    let (cd, files) = entries(bytes)?;
    let lookup = |name: &str| files.iter().find(|e| e.name == name);
    let res = if let Some(e) = lookup("resources.arsc") {
        Resources::parse(&e.read()?, dir.is_some())?
    } else {
        Resources::default()
    };
    let raw = lookup("AndroidManifest.xml")
        .context("missing manifest")?
        .read()?;
    let (xml, mut manifest) = xml::decode(&raw, &res, true)?;
    manifest["certificate"] = json!(signing::extract(&bytes[..cd], &files));
    if let Some(path) = dir {
        let min_sdk = manifest["min_sdk"]
            .as_str()
            .and_then(|s| s.parse().ok())
            .unwrap_or(1);
        manifest["resources"] = json!(decode(path, &files, &res, &xml, min_sdk)?);
    }
    if full {
        return scan(bytes, &files, manifest, packages);
    }
    let output = serde_json::to_vec(&manifest)?;
    ensure!(output.len() <= 16 * MB, "manifest output limit");
    Ok(output)
}

fn scan(bytes: &[u8], files: &[Entry], manifest: Value, packages: &[String]) -> Result<Vec<u8>> {
    let bank = Regex::new(r"(?i)\b(?:sbi|hdfc|icici|axis|kotak|phonepe|paytm|bhim|googlepay)\b")?;
    let dex_files: Vec<_> = files
        .iter()
        .filter(|e| {
            e.name.starts_with("classes") && !e.name.contains('/') && e.name.ends_with(".dex")
        })
        .collect();
    ensure!(dex_files.len() <= 64, "DEX file count limit");
    let size: usize = dex_files.iter().map(|e| e.size).sum();
    ensure!(size <= 256 * MB, "DEX size limit");
    let ((hashes, evidence), dexes) = rayon::join(
        || {
            rayon::join(
                || {
                    let (a, b) = rayon::join(|| Sha256::digest(bytes), || Sha1::digest(bytes));
                    (format!("{a:x}"), format!("{b:x}"))
                },
                || archive::evidence(files),
            )
        },
        || {
            let memory = dex::Memory::new();
            dex_files
                .par_iter()
                .map(|e| dex::parse(e, &bank, &memory))
                .collect::<Result<Vec<_>>>()
        },
    );
    let mut out = Scan {
        manifest,
        sha256: hashes.0,
        sha1: hashes.1,
        concealment_evidence: evidence?,
        ..Scan::default()
    };
    let mut strings = vec![];
    let mut classes = vec![];
    for d in dexes? {
        strings.extend(d.strings);
        classes.extend(d.classes);
        out.dangerous_apis_found.extend(d.apis);
        out.has_reflection |= d.reflection;
    }
    ensure!(strings.len() <= 1_000_000, "string count limit");
    out.obfuscation_score = dex::obfuscation(&strings);
    out.string_count = strings.len();
    out.class_findings = findings::collect(&classes);
    out.indicators = indicators::scan(strings.iter(), packages)?;
    let output = serde_json::to_vec(&out)?;
    ensure!(output.len() <= 64 * MB, "output limit");
    Ok(output)
}
fn run() -> Result<Vec<u8>> {
    let mut args = std::env::args_os().skip(1);
    let command = args.next().unwrap_or_default();
    let full = command == "scan";
    ensure!(
        full || command == "manifest" || command == "decode",
        "expected scan, manifest or decode"
    );
    let path = args.next().context("expected APK")?;
    let mut dir = None;
    if command == "decode" {
        dir = Some(PathBuf::from(args.next().context("expected directory")?));
    }
    let mut packages = vec![];
    while let Some(flag) = args.next() {
        let value = args.next().context("expected a value")?;
        match flag.to_str() {
            Some("--package") if full => packages.push(
                value
                    .into_string()
                    .ok()
                    .filter(|p| !p.is_empty())
                    .context("invalid package")?,
            ),
            _ => bail!("unexpected argument"),
        }
    }
    let mut bytes = vec![];
    fs::File::open(path)?
        .take((256 * MB + 1) as u64)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 256 * MB, "APK too large");
    if full || dir.is_some() {
        rayon::ThreadPoolBuilder::new()
            .num_threads(6)
            .build_global()?
    }
    analyze(&bytes, full, dir.as_deref(), &packages)
}
fn main() -> ExitCode {
    let (code, data) = match run() {
        Ok(data) => (ExitCode::SUCCESS, data),
        Err(e) => (
            ExitCode::FAILURE,
            json!({"error":format!("{e:#}")}).to_string().into_bytes(),
        ),
    };
    if std::io::stdout().lock().write_all(&data).is_err() {
        return ExitCode::FAILURE;
    }
    code
}
#[cfg(test)]
mod tests;
