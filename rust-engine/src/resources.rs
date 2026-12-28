//! Android chunk, string pool and resource table decoding.
use crate::archive::*;
use anyhow::{Context, Result, ensure};
use rayon::prelude::*;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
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

/// The strings of a pool, one after the other.
#[derive(Default)]
pub struct Pool {
    text: String,
    ends: Vec<u32>,
}

impl Pool {
    /// Offsets may all point at one string, and a file may hold many pools, so
    /// what is decoded comes off `budget`.
    pub fn parse(b: &[u8], budget: &mut usize) -> Result<Self> {
        let (ty, h, b) = chunk(b, 0)?;
        ensure!(ty == 1, "missing string pool");
        let n = int(b, 8)?;
        ensure!(n <= 500_000, "string count exceeded");
        let wide = int(b, 16)? & 256 == 0;
        let start = int(b, 20)?;
        let mut pool = Self::default();
        for j in 0..n {
            let mut i = start + int(b, h + j * 4)?;
            let len = length(b, &mut i, wide)?;
            let bytes = if wide {
                len * 2
            } else {
                length(b, &mut i, false)?
            };
            ensure!(bytes <= *budget, "string pool too large");
            let data = part(b, i, bytes)?;
            let before = pool.text.len();
            if wide {
                let units = data.as_chunks::<2>().0;
                pool.text.extend(
                    char::decode_utf16(units.iter().map(|&u| u16::from_le_bytes(u)))
                        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER)),
                );
            } else {
                pool.text.push_str(&String::from_utf8_lossy(data));
            }
            *budget = budget
                .checked_sub(pool.text.len() - before + 8)
                .context("string pool too large")?;
            pool.ends.push(u32::try_from(pool.text.len())?);
        }
        Ok(pool)
    }
    pub fn get(&self, id: usize) -> Result<&str> {
        let end = *self.ends.get(id).context("invalid string id")? as usize;
        let start = id.checked_sub(1).map_or(0, |i| self.ends[i] as usize);
        Ok(&self.text[start..end])
    }
}
pub fn get(strings: &[String], id: usize) -> Result<&str> {
    strings
        .get(id)
        .map(String::as_str)
        .context("invalid string id")
}
pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            c if allowed(c) => out.push(c),
            _ => {}
        }
    }
    out
}
/// Whether XML may contain this. One that is not makes the file unreadable.
fn allowed(c: char) -> bool {
    matches!(c, '\n' | '\t' | '\r') || !c.is_control() && !matches!(c, '\u{fffe}' | '\u{ffff}')
}
#[derive(Default)]
pub struct Resources {
    names: HashMap<usize, String>,
    /// How well the configuration fits any phone, and the value.
    values: HashMap<usize, (usize, String)>,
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
    /// `stored` has the name of every file in the app. `decode` also collects
    /// what `write` needs.
    pub fn parse(bytes: &[u8], stored: &HashSet<&str>, decode: bool) -> Result<Self> {
        let mut r = Self {
            budget: 64 * MB,
            ..Self::default()
        };
        let (_, mut pos, b) = chunk(bytes, 0)?;
        let mut global = None;
        // For all string pools together.
        let mut room = 48 * MB;
        while pos < b.len() {
            let (t, h, c) = chunk(b, pos)?;
            pos += c.len();
            match t {
                // Android ignores any pool after the first.
                1 if global.is_none() => global = Some(Pool::parse(c, &mut room)?),
                512 => {
                    let pkg = int(c, 8)?;
                    let mut pool = |at| {
                        let start = c.get(int(c, at)?..).context("missing pool")?;
                        Pool::parse(start, &mut room)
                    };
                    let (types, keys) = (pool(268)?, pool(276)?);
                    let none = Pool::default();
                    let strings = global.as_ref().unwrap_or(&none);
                    let mut p = h;
                    while p < c.len() {
                        let (kind, header, ty) = chunk(c, p)?;
                        p += ty.len();
                        if kind != 513 {
                            continue;
                        }
                        let idx = part(ty, 8, 1)?[0] as usize;
                        let name = types.get(idx.checked_sub(1).context("type")?)?;
                        let id = (pkg << 24) | (idx << 16);
                        r.read_type(ty, header, id, name, (strings, &keys), stored, decode)?;
                    }
                }
                _ => {}
            }
        }
        Ok(r)
    }
    #[allow(clippy::too_many_arguments)]
    fn read_type(
        &mut self,
        b: &[u8],
        header: usize,
        id: usize,
        kind: &str,
        pools: (&Pool, &Pool),
        stored: &HashSet<&str>,
        decode: bool,
    ) -> Result<()> {
        let (strings, keys) = pools;
        let flags = part(b, 9, 1)?[0];
        let count = int(b, 12)?;
        let start = int(b, 16)?;
        let config = part(b, 20, int(b, 20)?)?;
        let suffix = qualifier(config);
        let fit = fit(config);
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
            let name = keys.get(k)?;
            if !self.names.contains_key(&(id | key)) {
                self.charge(name.len() + kind.len() + 64)?;
                self.names.insert(id | key, format!("{kind}/{name}"));
            }
            if ef & 1 != 0 {
                continue;
            }
            let (ty, data) = if compact {
                (ef >> 8, int(b, pos + 4)?)
            } else {
                let p = pos + word(b, pos)?;
                (part(b, p + 3, 1)?[0] as usize, int(b, p + 4)?)
            };
            // The type may have any name: only its number matters to Android.
            if ty == 0 || !(decode || matches!(ty, 1 | 3)) {
                continue;
            }
            if ty == 3 {
                self.charge(strings.get(data)?.len())?
            }
            let val = self.value(ty, data, strings)?;
            let old = self.values.get(&(id | key)).map(|v| v.0);
            if old.is_none_or(|old| fit > 0 && fit >= old) {
                self.charge(val.len() + if old.is_none() { 64 } else { 0 })?;
                self.values.insert(id | key, (fit, val.clone()));
                if ty == 1 {
                    self.links.insert(id | key, data);
                } else {
                    self.links.remove(&(id | key));
                }
            }
            if !decode {
                continue;
            }
            let file = ty == 3 && (stored.contains(&*val) || val.starts_with("res/"));
            if file {
                // Stored anywhere, under any name, and perhaps under other kinds too.
                let folder = format!("res/{}{suffix}", component(kind));
                let last = val.rsplit('/').next().unwrap_or("");
                let nine = if val.ends_with(".9.png") { ".9" } else { "" };
                let ext = last.rsplit_once('.').map_or("", |(_, ext)| ext);
                self.charge(val.len() + folder.len() + name.len() + 64)?;
                if kind == "layout" {
                    let path = format!("{folder}/{}", component(&format!("{name}.xml")));
                    self.files.insert(val.clone(), path);
                } else {
                    let path = component(&format!("{name}{nine}.{ext}")).into_owned();
                    self.files
                        .entry(val.clone())
                        .or_insert_with(|| format!("{folder}/{path}"));
                }
            }
            let path = file && val.contains(['/', '.']);
            if kind == "string" || !path && (kind == "color" || ty == 3 && !val.is_empty()) {
                let kind = if kind == "color" { kind } else { "string" };
                let file = format!("res/values{suffix}/{kind}s.xml");
                let quoted = val.bytes().filter(|b| b"&<>\"".contains(b)).count();
                self.charge(val.len() + quoted * 5 + name.len() + 32)?;
                let line = format!(
                    "<{kind} name=\"{}\">{}</{kind}>\n",
                    escape(name),
                    escape(&val)
                );
                self.has_label |= fit > 0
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
    /// The files that `write` makes, in lower case.
    pub fn paths(&self) -> HashSet<String> {
        self.xml.keys().map(|p| p.to_ascii_lowercase()).collect()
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
        for _ in 0..20 {
            match self.links.get(&id) {
                Some(next) if self.values.contains_key(next) => id = *next,
                _ => break,
            }
        }
        self.values.get(&id).map(|v| v.1.as_str())
    }
    pub fn value(&self, ty: usize, data: usize, strings: &Pool) -> Result<String> {
        Ok(match ty {
            3 => strings.get(data)?.into(),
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

/// 0 for a configuration that only some phones use. Otherwise a value with a
/// higher number replaces one with a lower number, as on a current phone.
pub fn fit(config: &[u8]) -> usize {
    let sdk = word(config, 24).unwrap_or(0);
    let other = config.iter().enumerate().skip(4);
    let any_phone = other
        .filter(|(i, _)| !(24..26).contains(i))
        .all(|(_, &v)| v == 0);
    if any_phone && sdk <= 36 { 1 + sdk } else { 0 }
}

fn qualifier(c: &[u8]) -> String {
    let mut s = String::new();
    for (i, pre) in [(8, "-"), (10, "-r")] {
        if let Some(v) = c
            .get(i..i + 2)
            .filter(|x| x.iter().all(u8::is_ascii_alphabetic))
        {
            s.push_str(pre);
            let v = String::from_utf8_lossy(v);
            // One folder, however the letters are written.
            s.push_str(&if i == 8 {
                v.to_ascii_lowercase()
            } else {
                v.to_ascii_uppercase()
            });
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
