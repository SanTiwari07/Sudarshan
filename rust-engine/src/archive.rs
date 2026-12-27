//! APK central directory reader. Local flags and sizes are not authoritative.
use anyhow::{Context, Result, bail, ensure};
use flate2::read::DeflateDecoder;
use std::{collections::HashSet, fs, io::Read, path::Path};

pub const MB: usize = 1024 * 1024;
pub fn part(b: &[u8], i: usize, n: usize) -> Result<&[u8]> {
    b.get(i..)
        .and_then(|s| s.get(..n))
        .context("truncated record")
}
pub fn word(b: &[u8], i: usize) -> Result<usize> {
    Ok(u16::from_le_bytes(part(b, i, 2)?.try_into()?) as usize)
}
pub fn int(b: &[u8], i: usize) -> Result<usize> {
    Ok(u32::from_le_bytes(part(b, i, 4)?.try_into()?) as usize)
}
pub struct Entry<'a> {
    pub name: &'a str,
    pub size: usize,
    method: usize,
    data: &'a [u8],
}
impl Entry<'_> {
    pub fn read(&self) -> Result<Vec<u8>> {
        let raw = self.data;
        if self.method != 8 && raw.len() == self.size {
            return Ok(raw.to_vec());
        }
        // Reserving the full size avoids doubling past it. DEFLATE expands at
        // most 1032 times, so a false size cannot reserve much.
        let mut v = Vec::with_capacity((self.size + 1).min(raw.len() * 1032 + 64));
        let result = DeflateDecoder::new(raw)
            .take((self.size + 1) as u64)
            .read_to_end(&mut v);
        if result.is_ok() && v.len() == self.size {
            return Ok(v);
        }
        if raw.len() == self.size {
            return Ok(raw.to_vec());
        }
        bail!("bad compressed stream for {}", self.name)
    }
}
pub fn entries(b: &[u8]) -> Result<(usize, Vec<Entry<'_>>)> {
    let end = b
        .windows(4)
        .rposition(|w| w == b"PK\x05\x06")
        .context("missing ZIP end")?;
    part(b, end, 22)?;
    let start = int(b, end + 16)?;
    ensure!(start + int(b, end + 12)? <= end, "bad directory");
    let mut pos = start;
    let mut total = 0;
    let mut files = vec![];
    let mut names = HashSet::new();
    let count = word(b, end + 10)?;
    ensure!(count <= 50_000, "ZIP entry count limit");
    let mut compressed = 0;
    for _ in 0..count {
        ensure!(int(b, pos)? == 0x02014b50, "bad ZIP entry");
        let size = int(b, pos + 24)?;
        let n = word(b, pos + 28)?;
        ensure!(n <= 1024 && size <= 128 * MB, "entry limit");
        total += size;
        ensure!(total <= 512 * MB, "archive expansion limit");
        let name = std::str::from_utf8(part(b, pos + 46, n)?)?;
        let local = int(b, pos + 42)?;
        let method = word(b, pos + 10)?;
        let packed = int(b, pos + 20)?;
        compressed += packed;
        ensure!(compressed <= 512 * MB, "compressed data limit");
        pos += 46 + n + word(b, pos + 30)? + word(b, pos + 32)?;
        // As with Android's ZIP index, use the first occurrence.
        if !names.insert(name) || name.ends_with('/') {
            continue;
        }
        ensure!(int(b, local)? == 0x04034b50, "bad local header");
        let offset = local + 30 + word(b, local + 26)? + word(b, local + 28)?;
        let data = part(part(b, 0, start)?, offset, packed)?;
        files.push(Entry {
            name,
            size,
            method,
            data,
        });
    }
    ensure!(pos <= end, "overlapping ZIP");
    Ok((start, files))
}

// Only write into a newly created tree. Disallow device names, alternate
// streams, absolute names, backslashes, empty and relative components.
pub fn write(root: &Path, name: &str, data: &[u8]) -> Result<()> {
    if name.split('/').any(|s| {
        let stem = s
            .split('.')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_uppercase();
        s.is_empty()
            || s.ends_with(['.', ' '])
            || s.contains(['\\', ':', '\0'])
            || matches!(
                stem.as_str(),
                "AUX" | "CON" | "PRN" | "NUL" | "CONIN$" | "CONOUT$"
            )
            || stem.starts_with("COM") && stem.len() == 4
            || stem.starts_with("LPT") && stem.len() == 4
    }) {
        return Ok(());
    }
    let path = root.join(name);
    fs::create_dir_all(path.parent().context("no parent")?)?;
    fs::write(path, data)?;
    Ok(())
}

pub fn evidence(files: &[Entry]) -> Result<Vec<String>> {
    let mut out = vec![];
    let primary = files
        .iter()
        .find(|e| e.name == "classes.dex")
        .map_or(0, |e| e.size);
    for e in files {
        let name = e.name;
        if e.size < 65536 || (name.ends_with(".dex") && !name.contains('/')) {
            continue;
        }
        let data = e.read()?;
        let kb = e.size / 1024;
        if data.starts_with(b"PK\x03\x04") || data.starts_with(b"dex\n") {
            let kind = if data.starts_with(b"PK") {
                "APK"
            } else {
                "DEX"
            };
            out.push(format!("Nested {kind} concealed at '{name}' ({kb} KB) - executable payload shipped as a resource"));
        } else if e.size > 65536.max(primary / 4) {
            let mut counts = [0u32; 256];
            for &x in part(&data, 0, 65536)? {
                counts[x as usize] += 1
            }
            let ent = crate::entropy(counts.into_iter(), 65536) / 8.;
            if ent > 0.95 {
                out.push(format!("Encrypted blob '{name}' ({kb} KB, entropy {ent:.2}) vs {} KB classes.dex - payload likely unpacked at runtime",primary/1024));
            }
        }
        if out.len() == 5 {
            break;
        }
    }
    Ok(out)
}
