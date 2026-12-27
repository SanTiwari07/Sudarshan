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
    collections::BTreeSet,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::ExitCode,
    sync::atomic::{AtomicUsize, Ordering},
};

fn entropy(freq: impl Iterator<Item = u32>, n: usize) -> f64 {
    -freq
        .filter(|&x| x != 0)
        .map(|c| {
            let p = c as f64 / n as f64;
            p * p.log2()
        })
        .sum::<f64>()
}

fn decode(
    dir: &Path,
    files: &[Entry],
    res: &Resources,
    manifest: &str,
    min_sdk: usize,
) -> Result<()> {
    // Never follow existing symlinks in a previous decode.
    fs::create_dir(dir).context("decode directory must be new")?;
    write(dir, "AndroidManifest.xml", manifest.as_bytes())?;
    res.write(dir)?;
    let total = AtomicUsize::new(0);
    // APKTool folds layouts that apply at the minimum SDK into the base
    // directory. Pick the highest applicable version before parallel writes.
    let mut selected = std::collections::HashMap::new();
    for e in files {
        let path = if e.name.starts_with("res/") && e.name.matches('/').count() == 2 {
            e.name
        } else {
            res.files.get(e.name).map_or(e.name, String::as_str)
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
        let slot = selected.entry(name).or_insert((version, e));
        if slot.0 < version {
            *slot = (version, e)
        }
    }
    // Keep every layout, value, and image used by VIDE. Other XML is
    // inspected in memory and only materialized if either downstream
    // extractor can consume it (including one-character resource names).
    let resource_hint = Regex::new(
        r"(?i)#|@string/|https?://(?:[0-9]|[a-z0-9-]+\.(?:top|xyz|ru|tk|pw|cc)\b)|accessibilityservice|send_sms|type_application_overlay|system_alert_window",
    )?;
    selected
        .par_iter()
        .try_for_each(|(path, (_, e))| -> Result<()> {
            let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
            let wanted = if path.starts_with("classes") && !path.contains('/') && ext == "dex" {
                true
            } else if path.starts_with("assets/") {
                matches!(ext.as_str(), "html" | "htm" | "xhtml" | "css" | "js")
            } else {
                path.starts_with("res/")
                    && matches!(
                        ext.as_str(),
                        "xml" | "png" | "webp" | "jpg" | "json" | "properties" | "txt"
                    )
            };
            if !wanted {
                return Ok(());
            }
            let stem = Path::new(path)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or_default();
            let keep = stem.chars().count() == 1
                || [
                    "res/drawable/",
                    "res/drawable-hdpi/",
                    "res/mipmap-hdpi/",
                    "res/layout",
                    "res/values",
                ]
                .iter()
                .any(|s| path.starts_with(s));
            if !keep && matches!(ext.as_str(), "png" | "webp" | "jpg") {
                return Ok(());
            }
            let mut data = e.read()?;
            if ext == "xml" && data.starts_with(&[3, 0]) {
                data = xml::decode(&data, res, false)?.0.into_bytes();
            } else if path.ends_with(".9.png")
                && let Ok(png) = ninepatch::decode(&data)
            {
                data = png
            }
            ensure!(
                total.fetch_add(data.len(), Ordering::Relaxed) + data.len() <= 256 * MB,
                "decode limit"
            );
            if ext == "xml" && !keep && !resource_hint.is_match(&String::from_utf8_lossy(&data)) {
                return Ok(());
            }
            write(dir, path, &data)
        })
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
        decode(path, &files, &res, &xml, min_sdk)?;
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
            let budget = AtomicUsize::new(0);
            dex_files
                .par_iter()
                .map(|e| {
                    let d = dex::parse(e, &bank)?;
                    let bytes = d.strings.iter().map(|s| s.len() + 24).sum::<usize>()
                        + d.classes.len() * 128;
                    ensure!(
                        budget.fetch_add(bytes, Ordering::Relaxed) + bytes <= 96 * MB,
                        "DEX output limit"
                    );
                    Ok(d)
                })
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
