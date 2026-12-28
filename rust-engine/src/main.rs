mod archive;
mod decode;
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
        let stored = files.iter().map(|e| e.name).collect::<HashSet<_>>();
        Resources::parse(&e.read()?, &stored, dir.is_some())?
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
        let (facts, unreadable) = decode::decode(path, &files, &res, &xml, min_sdk)?;
        manifest["resources"] = json!(facts);
        manifest["resources"]["unreadable_files"] = json!(unreadable);
    }
    drop((res, raw, xml));
    if full {
        return scan(bytes, &files, manifest, packages);
    }
    let output = serde_json::to_vec(&manifest)?;
    ensure!(output.len() <= 16 * MB, "manifest output limit");
    Ok(output)
}

fn scan(bytes: &[u8], files: &[Entry], manifest: Value, packages: &[String]) -> Result<Vec<u8>> {
    let bank = Regex::new(r"(?i)\b(?:sbi|hdfc|icici|axis|kotak|phonepe|paytm|bhim|googlepay)\b")?;
    let dex_files: Vec<_> = files.iter().filter(|e| archive::is_dex(e.name)).collect();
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
