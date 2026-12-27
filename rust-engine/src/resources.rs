//! Android chunk, string pool and resource table decoding.
use crate::archive::*;
use anyhow::{Context, Result, ensure};
use rayon::prelude::*;
use std::{
    collections::{BTreeMap, HashMap},
    path::Path,
};
use sudarshan_vide::resources::{File, inspect};

pub fn chunk(b: &[u8], offset: usize) -> Result<(usize, usize, &[u8])> {
    let typ = word(b, offset)?;
    let hdr = word(b, offset + 2)?;
    let size = int(b, offset + 4)?;
    ensure!(hdr >= 8 && hdr <= size, "bad chunk size");
    Ok((typ, hdr, part(b, offset, size)?))
}

fn length(b: &[u8], i: &mut usize, wide: bool) -> Result<usize> {
    let next = |p: &mut usize| -> Result<usize> {
        let n = if wide {
            word(b, *p)?
        } else {
            part(b, *p, 1)?[0] as usize
        };
        *p += if wide { 2 } else { 1 };
        Ok(n)
    };
    let n = next(i)?;
    let flag = if wide { 32768 } else { 128 };
    Ok(if n < flag {
        n
    } else {
        (n - flag) * 2 * flag + next(i)?
    })
}

pub fn pool(b: &[u8]) -> Result<Vec<String>> {
    let (ty, h, b) = chunk(b, 0)?;
    ensure!(ty == 1, "missing string pool");
    let n = int(b, 8)?;
    ensure!(n <= 500_000, "string count exceeded");
    let wide = int(b, 16)? & 256 == 0;
    let start = int(b, 20)?;
    // Offsets may all point at one string, and each copy needs memory of its own.
    let mut budget = 48 * MB;
    let mut out = Vec::new();
    for j in 0..n {
        let mut i = start + int(b, h + j * 4)?;
        let len = length(b, &mut i, wide)?;
        let bytes = if wide {
            len * 2
        } else {
            length(b, &mut i, false)?
        };
        ensure!(bytes <= budget, "string pool too large");
        let data = part(b, i, bytes)?;
        let text = if wide {
            String::from_utf16_lossy(
                &data
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|p| u16::from_le_bytes([p[0], p[1]]))
                    .collect::<Vec<_>>(),
            )
        } else {
            String::from_utf8_lossy(data).into_owned()
        };
        budget = budget
            .checked_sub(text.len() + 48)
            .context("string pool too large")?;
        out.push(text);
    }
    Ok(out)
}
pub fn get(strings: &[String], id: usize) -> Result<&str> {
    strings
        .get(id)
        .map(String::as_str)
        .context("invalid string id")
}
pub fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace(|c| !allowed(c), "")
}
/// Whether XML may contain this. One that is not makes the file unreadable.
fn allowed(c: char) -> bool {
    matches!(c, '\n' | '\t' | '\r') || !c.is_control() && !matches!(c, '\u{fffe}' | '\u{ffff}')
}
#[derive(Default)]
pub struct Resources {
    names: HashMap<usize, String>,
    values: HashMap<usize, String>,
    /// Values that point at another resource.
    links: HashMap<usize, usize>,
    pub files: HashMap<String, String>,
    xml: BTreeMap<String, String>,
    /// The app has at least one string that VIDE accepts as a label.
    pub has_label: bool,
    budget: usize,
    entries: usize,
}
impl Resources {
    pub fn parse(bytes: &[u8], decode: bool) -> Result<Self> {
        let mut r = Self {
            budget: 64 * MB,
            ..Self::default()
        };
        let (_, mut pos, b) = chunk(bytes, 0)?;
        let mut global = Vec::new();
        while pos < b.len() {
            let (t, h, c) = chunk(b, pos)?;
            pos += c.len();
            match t {
                1 => global = pool(c)?,
                512 => {
                    let pkg = int(c, 8)?;
                    let types = pool(c.get(int(c, 268)?..).context("type pool")?)?;
                    let keys = pool(c.get(int(c, 276)?..).context("key pool")?)?;
                    let mut p = h;
                    while p < c.len() {
                        let (kind, header, ty) = chunk(c, p)?;
                        p += ty.len();
                        if kind != 513 {
                            continue;
                        }
                        let idx = part(ty, 8, 1)?[0] as usize;
                        let name = get(&types, idx.checked_sub(1).context("type")?)?;
                        let id = (pkg << 24) | (idx << 16);
                        r.read_type(ty, header, id, name, (&global, &keys), decode)?;
                    }
                }
                _ => {}
            }
        }
        Ok(r)
    }
    fn read_type(
        &mut self,
        b: &[u8],
        header: usize,
        id: usize,
        kind: &str,
        pools: (&[String], &[String]),
        decode: bool,
    ) -> Result<()> {
        let (strings, keys) = pools;
        let flags = part(b, 9, 1)?[0];
        let count = int(b, 12)?;
        let start = int(b, 16)?;
        let config = part(b, 20, int(b, 20)?)?;
        let default = config
            .get(4..)
            .context("bad config")?
            .iter()
            .all(|&v| v == 0);
        let suffix = qualifier(config);
        self.entries += count;
        ensure!(self.entries <= 4_000_000, "resource count exceeded");
        for i in 0..count {
            let (key, offset) = if flags & 1 != 0 {
                (word(b, header + i * 4)?, word(b, header + i * 4 + 2)? * 4)
            } else if flags & 2 != 0 {
                let v = word(b, header + i * 2)?;
                if v == 65535 {
                    continue;
                }
                (i, v * 4)
            } else {
                let v = int(b, header + i * 4)?;
                if v == 0xffffffff {
                    continue;
                }
                (i, v)
            };
            let pos = start + offset;
            let ef = word(b, pos + 2)?;
            let compact = ef & 8 != 0;
            let k = if compact {
                word(b, pos)?
            } else {
                int(b, pos + 4)?
            };
            let name = get(keys, k)?;
            self.charge(name.len() + kind.len() + 32)?;
            self.names
                .entry(id | key)
                .or_insert_with(|| format!("{kind}/{name}"));
            if ef & 1 != 0 || !(decode || kind == "string") {
                continue;
            }
            let (ty, data) = if compact {
                (ef >> 8, int(b, pos + 4)?)
            } else {
                let p = pos + word(b, pos)?;
                (part(b, p + 3, 1)?[0] as usize, int(b, p + 4)?)
            };
            if ty == 3 {
                self.charge(get(strings, data)?.len())?
            }
            let val = self.value(ty, data, strings)?;
            self.charge(val.len())?;
            if default || !self.values.contains_key(&(id | key)) {
                self.values.insert(id | key, val.clone());
                if ty == 1 {
                    self.links.insert(id | key, data);
                } else {
                    self.links.remove(&(id | key));
                }
            }
            if !decode {
                continue;
            }
            if kind == "layout" && ty == 3 {
                // Stored anywhere, under any name, and perhaps under other kinds too.
                self.files
                    .insert(val.clone(), format!("res/layout{suffix}/{name}.xml"));
            } else if kind != "string" && ty == 3 && val.contains('/') {
                if let Some((_, ext)) = val.rsplit_once('.') {
                    let nine = if val.ends_with(".9.png") { ".9" } else { "" };
                    self.files
                        .entry(val.clone())
                        .or_insert_with(|| format!("res/{kind}{suffix}/{name}{nine}.{ext}"));
                }
            } else if matches!(kind, "string" | "color") {
                let file = format!("res/values{suffix}/{kind}s.xml");
                let line = format!(
                    "<{kind} name=\"{}\">{}</{kind}>\n",
                    escape(name),
                    escape(&val)
                );
                self.charge(line.len())?;
                self.has_label |= default
                    && kind == "string"
                    && (3..=64).contains(&val.trim().chars().filter(|&c| allowed(c)).count());
                self.xml
                    .entry(file)
                    .or_insert_with(|| "<resources>\n".into())
                    .push_str(&line);
            }
        }
        Ok(())
    }
    fn charge(&mut self, n: usize) -> Result<()> {
        self.budget = self.budget.checked_sub(n).context("resource size limit")?;
        Ok(())
    }
    pub fn defines(&self, path: &str) -> bool {
        self.xml.contains_key(path)
    }
    /// What `write` puts on the disk, at least.
    pub fn size(&self) -> usize {
        self.xml.values().map(String::len).sum()
    }
    pub fn write(&self, dir: &Path) -> Result<Vec<File>> {
        ensure!(self.xml.len() < 4096, "too many resource configs");
        self.xml
            .par_iter()
            .map(|(name, xml)| {
                let xml = format!("{xml}</resources>");
                write(dir, name, xml.as_bytes())?;
                Ok(inspect(name.clone(), xml.as_bytes()))
            })
            .collect()
    }
    /// The value of a resource, through any others it points at.
    pub fn resolve(&self, mut id: usize) -> Option<&str> {
        for _ in 0..12 {
            match self.links.get(&id) {
                Some(next) if self.values.contains_key(next) => id = *next,
                _ => break,
            }
        }
        self.values.get(&id).map(String::as_str)
    }
    pub fn value(&self, ty: usize, data: usize, strings: &[String]) -> Result<String> {
        Ok(match ty {
            3 => get(strings, data)?.into(),
            1 | 2 => {
                let prefix = if ty == 1 { '@' } else { '?' };
                if let Some(name) = self.names.get(&data) {
                    let name = if ty == 2 {
                        name.strip_prefix("attr/").unwrap_or(name)
                    } else {
                        name
                    };
                    format!("{prefix}{name}")
                } else {
                    format!("{prefix}{data:08x}")
                }
            }
            18 => (data != 0).to_string(),
            28..=31 => format!("#{data:08x}"),
            17 => format!("0x{data:x}"),
            _ => (data as i32).to_string(),
        })
    }
}

fn qualifier(c: &[u8]) -> String {
    let mut s = String::new();
    for (i, pre) in [(8, "-"), (10, "-r")] {
        if let Some(v) = c
            .get(i..i + 2)
            .filter(|x| x.iter().all(u8::is_ascii_alphabetic))
        {
            s.push_str(pre);
            s.push_str(&String::from_utf8_lossy(v));
        }
    }
    if c.get(12) == Some(&2) {
        s.push_str("-land")
    }
    if c.get(29).is_some_and(|x| x & 48 == 32) {
        s.push_str("-night")
    }
    s.push_str(match word(c, 14).unwrap_or(0) {
        120 => "-ldpi",
        160 => "-mdpi",
        240 => "-hdpi",
        320 => "-xhdpi",
        480 => "-xxhdpi",
        640 => "-xxxhdpi",
        65535 => "-nodpi",
        65534 => "-anydpi",
        _ => "",
    });
    let sdk = word(c, 24).unwrap_or(0);
    if sdk > 4 {
        s.push_str(&format!("-v{sdk}"))
    }
    s
}
