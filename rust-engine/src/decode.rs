//! Writes the parts of an app that the services read again.
use crate::{archive::*, ninepatch, resources::Resources, xml};
use anyhow::{Context, Result, ensure};
use rayon::prelude::*;
use regex::Regex;
use std::{
    collections::{HashMap, HashSet},
    fs,
    path::Path,
    sync::{
        LazyLock,
        atomic::{AtomicUsize, Ordering},
    },
};
use sudarshan_vide::resources as facts;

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
            const NAMED: &str = "&amp .period /sol _lowbar _UnderBar #num %percnt ?quest \
                !excl $dollar 'apos (lpar )rpar *ast *midast +plus ,comma :colon ;semi =equals \
                @commat [lsqb [lbrack ]rsqb ]rbrack ^Hat {lcub {lbrace }rcub }rbrace \\bsol";
            let named = c.get(3).and_then(|m| {
                let mut all = NAMED.split(' ');
                all.find(|known| known[1..] == *m.as_str())?.chars().next()
            });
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

/// Passes on the file name in every `src` of the page. A comment or a quoted
/// value can hide where a tag starts, so the tag does not matter here.
pub fn sources(page: &[u8], mut found: impl FnMut(&str)) {
    use regex::bytes::Regex;
    static SRC: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"(?i-u)src\s*=\s*(?:(["'])|([^\s<>"'][^\s<>]*))"#).unwrap());
    for part in SRC.captures_iter(page) {
        let end = part.get(0).unwrap().end();
        let value = match (part.get(1), part.get(2)) {
            (Some(quote), _) => {
                let rest = &page[end..];
                let close = rest.iter().position(|c| *c == quote.as_bytes()[0]);
                &rest[..close.unwrap_or(0)]
            }
            (_, value) => value.map_or(&[][..], |v| v.as_bytes()),
        };
        // Nothing this long before the `?` is the address of a file.
        let value = &value[..value.len().min(MB)];
        let url = unescape_html(&String::from_utf8_lossy(value));
        let path = url.split(['?', '#']).next().unwrap_or("").trim();
        if let Some(name) = percent_decode(path).rsplit('/').next()
            && !name.is_empty()
        {
            found(name);
        }
    }
}

/// Images and pages have a `src` too.
fn may_be_script(data: &[u8]) -> bool {
    let start = data.trim_ascii_start();
    let wide = data.starts_with(b"\xff\xfe") || data.starts_with(b"\xfe\xff");
    let markup = start.starts_with(b"<") && !start.starts_with(b"<!--");
    !markup && (wide || !data[..data.len().min(1024)].contains(&0))
}

/// Names of files that the app's own pages load as scripts. Those may end in
/// anything.
fn page_scripts<'a>(files: &[Entry<'a>]) -> Result<HashSet<&'a str>> {
    let assets: HashSet<&str> = files
        .iter()
        .filter(|e| e.name.starts_with("assets/"))
        .filter_map(|e| e.name.rsplit('/').next())
        .collect();
    let mut scripts = HashSet::new();
    // One at a time: a small app may hold hundreds of megabytes of pages.
    for page in files.iter().filter(|e| is_page(e.name)) {
        if let Ok(data) = page.read() {
            sources(&data, |name| {
                scripts.extend(assets.get(name));
            });
        }
    }
    Ok(scripts)
}

/// A file of the app and where it goes.
struct Pick<'a> {
    entry: &'a Entry<'a>,
    index: usize,
    /// Of two files for one place, the one that the resource table names, then
    /// the one for the later Android version.
    rank: (bool, usize),
    moved: bool,
    path: String,
    disk: String,
}

/// APKTool folds layouts that apply at the minimum SDK into the base directory.
/// Do the same, and give every file a place of its own on any system.
fn pick<'a>(
    files: &'a [Entry<'a>],
    res: &'a Resources,
    min_sdk: usize,
) -> HashMap<String, Pick<'a>> {
    let written = res.paths();
    let mut picked: HashMap<String, Pick> = HashMap::new();
    for (index, entry) in files.iter().enumerate() {
        // Android goes by the resource table, so a layout may be stored under
        // any path. Keep the stored name only when it says the same.
        let name = entry.name;
        let folder = |path: &str| path.split(['/', '-']).nth(1).map(str::to_owned);
        let ext = |path: &str| path.rsplit_once('.').map(|(_, ext)| ext.to_owned());
        let ordinary = name.starts_with("res/") && name.matches('/').count() == 2;
        let real = res.files.get(name).filter(|_| !is_dex(name));
        let path = match real {
            Some(real) if !ordinary || folder(real) != folder(name) || ext(real) != ext(name) => {
                real
            }
            _ => name,
        };
        let moved = path != name;
        let mut path = path.to_owned();
        let whole = local_path(&path).to_ascii_lowercase();
        let mut version = 0;
        if path.starts_with("res/")
            && let Some((base, file)) = path.rsplit_once('/')
            && let Some((base, v)) = base.rsplit_once("-v")
            && let Ok(sdk) = v.parse::<usize>()
            && sdk <= min_sdk
        {
            path = format!("{base}/{file}");
            version = sdk;
        }
        let disk = local_path(&path);
        let mut key = disk.to_ascii_lowercase();
        if written.contains(&whole) || written.contains(&key) {
            continue;
        }
        let mut new = Pick {
            entry,
            index,
            rank: (real.is_some(), version),
            moved,
            path,
            disk,
        };
        if let Some(old) = picked.get_mut(&key) {
            // One name for two stored files. A decoy may have the name of the
            // layout that the app shows, so keep both.
            let decoy = new.moved || old.moved || new.rank.0 != old.rank.0;
            if new.path == old.path && !(decoy && new.path.starts_with("res/layout")) {
                if new.rank > old.rank {
                    *old = new;
                }
                continue;
            }
            if new.rank > old.rank {
                std::mem::swap(old, &mut new);
                std::mem::swap(&mut old.disk, &mut new.disk);
            }
            key = free_place(&mut new, &picked);
        }
        picked.insert(key, new);
    }
    // A name cannot be a file and a folder at once.
    let folders = |key: &String| {
        let ends = key.match_indices('/').map(|(i, _)| key[..i].to_owned());
        ends.filter(|f| picked.contains_key(f)).collect::<Vec<_>>()
    };
    let blocked: HashSet<_> = picked.keys().flat_map(folders).collect();
    for key in blocked {
        if let Some(mut file) = picked.remove(&key) {
            let key = free_place(&mut file, &picked);
            picked.insert(key, file);
        }
    }
    picked
}

fn free_place(file: &mut Pick, picked: &HashMap<String, Pick>) -> String {
    let ext = file.entry.name.rsplit(['.', '/']).next().unwrap_or("");
    let ext = if file.path.ends_with(".xml") {
        "xml"
    } else {
        ext
    };
    let (folder, name) = file.disk.rsplit_once('/').unwrap_or(("", &file.disk));
    // Short enough to stay as it is.
    let name: String = name.chars().take(60).collect();
    let mut number = file.index.to_string();
    loop {
        let name = format!("{name}.{number}.{ext}");
        let disk = local_path(format!("{folder}/{name}").trim_start_matches('/'));
        let key = disk.to_ascii_lowercase();
        if !picked.contains_key(&key) {
            file.disk = disk;
            return key;
        }
        number.push('_');
    }
}

///
/// One file that cannot be read must not hide the others, so it is left out and
/// counted. The count is the second value.
pub fn decode(
    dir: &Path,
    files: &[Entry],
    res: &Resources,
    manifest: &str,
    min_sdk: usize,
) -> Result<(facts::Facts, usize)> {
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
    let unreadable = AtomicUsize::new(0);
    let skip = || {
        unreadable.fetch_add(1, Ordering::Relaxed);
        charge(MB / 4) // It cost time to find out.
    };
    let read = |e: &Entry| -> Result<Option<Vec<u8>>> {
        // The smallest files come first, so a few huge ones cannot use up what
        // the others need.
        if total.load(Ordering::Relaxed) + e.size > 192 * MB {
            unreadable.fetch_add(1, Ordering::Relaxed);
            return Ok(None);
        }
        charge(e.size)?;
        let data = e.read().ok();
        if data.is_none() {
            skip()?;
        }
        Ok(data)
    };
    let picked = pick(files, res, min_sdk);
    let scripts = page_scripts(files)?;
    let unused = |wanted: String, number: usize, ext: &str| {
        let mut path = format!("{wanted}.{ext}");
        let mut number = number.to_string();
        while picked.contains_key(&path.to_ascii_lowercase()) {
            path = format!("{wanted}.{number}.{ext}");
            number.push('_');
        }
        path
    };
    let mut by_size: Vec<_> = picked.values().collect();
    by_size.sort_by_key(|file| file.entry.size);
    let files = by_size
        .into_iter()
        .par_bridge() // Keeps the order in which files are started.
        .map(|file| -> Result<Option<facts::File>> {
            let (path, e) = (&*file.path, file.entry);
            if is_dex(e.name) {
                // The constant pool is the last source of labels.
                if !res.has_label
                    && let Some(data) = read(e)?
                {
                    write(dir, path, &data)?;
                }
                return Ok(None);
            }
            let (folder, name) = path.rsplit_once('/').unwrap_or(("", path));
            let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
            if path.starts_with("assets/") {
                let web = is_page(path) || matches!(ext.as_str(), "css" | "js" | "mjs" | "json");
                // Whatever it is called, a file loaded as a script is one.
                let script =
                    scripts.contains(name) && !matches!(ext.as_str(), "js" | "mjs" | "json");
                if web || script {
                    let Some(data) = read(e)? else {
                        return Ok(None);
                    };
                    if web {
                        write(dir, &file.disk, &data)?;
                    }
                    if script && may_be_script(&data) {
                        charge(data.len())?;
                        write(dir, &unused(file.disk.clone(), file.index, "js"), &data)?;
                    }
                    return Ok(None);
                }
            }
            let resource = path.starts_with("res/");
            let binary = e.is_binary_xml();
            if !resource && !binary {
                return Ok(None);
            }
            // Only these are opened again. The rest is inspected in memory.
            let image = matches!(ext.as_str(), "png" | "webp" | "jpg");
            let layout = folder == "res/layout" || folder.starts_with("res/layout-");
            let mut keep = if image {
                matches!(
                    folder,
                    "res/drawable" | "res/drawable-hdpi" | "res/mipmap-hdpi"
                )
            } else {
                layout
                    || folder.starts_with("res/values")
                        && matches!(name, "strings.xml" | "colors.xml")
            };
            let readable = resource && facts::has_text(&ext);
            let mut data = vec![];
            if keep || readable || binary {
                let found = read(e)?;
                keep &= found.is_some();
                data = found.unwrap_or_default();
                let plain = ext == "xml" && data.starts_with(&[3, 0]);
                if plain || binary && !data.is_empty() {
                    match xml::decode(&data, res, false) {
                        Ok((text, _)) => {
                            data = text.into_bytes();
                            // A small binary file can expand into a very large one.
                            charge(data.len())?;
                            if !layout && is_screen(&data) {
                                let place = format!("res/layout/found_{}", file.index);
                                write(dir, &unused(place, file.index, "xml"), &data)?;
                            }
                        }
                        Err(_) if readable => {
                            skip()?;
                            keep = false;
                            data.clear();
                        }
                        Err(_) => {}
                    }
                } else if path.ends_with(".9.png")
                    && let Ok(png) = ninepatch::decode(&data)
                {
                    data = png;
                    charge(data.len())?;
                }
            }
            if keep {
                write(dir, &file.disk, &data)?;
            }
            if !resource {
                return Ok(None);
            }
            let text = if readable { &data[..] } else { &[] };
            let file = facts::inspect(path.to_owned(), text);
            charge(file.size())?;
            Ok(Some(file))
        })
        .collect::<Result<Vec<_>>>()?;
    found.extend(files.into_iter().flatten());
    Ok((facts::combine(found), unreadable.into_inner()))
}

/// The resource type may have any name, so go by what is inside: only a layout
/// has text and a width.
fn is_screen(xml: &[u8]) -> bool {
    use regex::bytes::Regex;
    static WIDTH: LazyLock<Regex> = LazyLock::new(|| Regex::new(" android:layout_width=").unwrap());
    static TEXT: LazyLock<Regex> = LazyLock::new(|| Regex::new(" android:(?:text|hint)=").unwrap());
    WIDTH.is_match(xml) && TEXT.is_match(xml)
}
