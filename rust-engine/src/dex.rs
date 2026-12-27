use crate::{archive::*, resources::get};
use anyhow::{Context, Result, bail, ensure};
use regex::Regex;
use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Default)]
pub struct Class {
    pub name: String,
    pub superclass: String,
    // Only references relevant to the fraud rules in `findings` are kept.
    pub calls: BTreeSet<String>,
    pub strings: BTreeSet<String>,
    pub banking_keyword: bool,
    pub overlay_type: bool,
}
#[derive(Default)]
pub struct Dex {
    pub strings: Vec<String>,
    pub classes: Vec<Class>,
    pub apis: BTreeSet<&'static str>,
    pub reflection: bool,
}
fn uleb(b: &[u8], p: &mut usize) -> Result<usize> {
    let mut n = 0;
    for i in 0..5 {
        let x = *b.get(*p).context("truncated ULEB128")? as usize;
        *p += 1;
        n |= (x & 127) << (i * 7);
        if x < 128 && n <= u32::MAX as usize {
            return Ok(n);
        }
    }
    bail!("invalid ULEB128")
}
fn table(b: &[u8], at: usize, width: usize, max: usize) -> Result<&[u8]> {
    let n = int(b, at)?;
    ensure!(n <= max, "DEX table too large");
    part(b, int(b, at + 4)?, n * width)
}
/// Memory all DEX files of one APK may use for strings and classes. They are
/// parsed at the same time, so each reserves its share before allocating it.
pub struct Memory(AtomicUsize);
impl Memory {
    pub fn new() -> Self {
        Self(AtomicUsize::new(192 * MB))
    }
    fn reserve(&self, n: usize) -> Result<()> {
        self.0
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
                left.checked_sub(n)
            })
            .map(|_| ())
            .map_err(|_| anyhow::anyhow!("DEX output limit"))
    }
}

fn strings(b: &[u8], memory: &Memory) -> Result<Vec<String>> {
    let mut out = vec![];
    let mut budget = 48 * MB;
    for entry in table(b, 56, 4, 500_000)?.as_chunks::<4>().0 {
        let mut p = int(entry, 0)?;
        uleb(b, &mut p)?;
        let data = b.get(p..).context("bad string offset")?;
        let end = data
            .iter()
            .take(budget + 1)
            .position(|&x| x == 0)
            .with_context(|| {
                if data.len() > budget {
                    "string limit"
                } else {
                    "unterminated DEX string"
                }
            })?;
        budget -= end;
        memory.reserve(end + 24)?;
        let bytes = &data[..end];
        out.push(match cesu8::from_java_cesu8(bytes) {
            Ok(s) => s.into_owned(),
            Err(_) => {
                // Each invalid byte becomes a three-byte replacement character.
                memory.reserve(2 * end)?;
                String::from_utf8_lossy(bytes).into_owned()
            }
        });
    }
    Ok(out)
}

fn class_name(s: &str) -> String {
    s.strip_prefix('L')
        .unwrap_or(s)
        .trim_end_matches(';')
        .replace('/', ".")
}
fn width(b: &[u8]) -> Result<usize> {
    let op = word(b, 0)?;
    Ok(match op {
        0x100 => 4 + 2 * word(b, 2)?,
        0x200 => 2 + 4 * word(b, 2)?,
        0x300 => 4 + (word(b, 2)? * int(b, 4)?).div_ceil(2),
        _ => match op & 255 {
            0x18 => 5,
            0xfa | 0xfb => 4,
            0x03
            | 0x06
            | 0x09
            | 0x14
            | 0x17
            | 0x1b
            | 0x24..=0x26
            | 0x2a..=0x2c
            | 0x6e..=0x72
            | 0x74..=0x78
            | 0xfc
            | 0xfd => 3,
            0x02
            | 0x05
            | 0x08
            | 0x13
            | 0x15
            | 0x16
            | 0x19
            | 0x1a
            | 0x1c
            | 0x1f
            | 0x20
            | 0x22
            | 0x23
            | 0x29
            | 0x2d..=0x3d
            | 0x44..=0x6d
            | 0x90..=0xaf
            | 0xd0..=0xe2
            | 0xfe
            | 0xff => 2,
            _ => 1,
        },
    })
}

struct Method<'a> {
    owner: &'a str,
    name: &'a str,
    interesting: bool,
    bank: bool,
    used: bool,
}
struct Reader<'a> {
    b: &'a [u8],
    memory: &'a Memory,
    strings: &'a [String],
    methods: Vec<Method<'a>>,
    bank: Vec<bool>,
    budget: usize,
    steps: usize,
}
impl Reader<'_> {
    fn charge(&mut self, n: usize) -> Result<()> {
        self.budget = self.budget.checked_sub(n).context("DEX fact limit")?;
        Ok(())
    }
    fn data(&mut self, mut p: usize, c: &mut Class) -> Result<()> {
        if p == 0 {
            return Ok(());
        }
        let b = self.b;
        let fields = uleb(b, &mut p)? + uleb(b, &mut p)?;
        let counts = [uleb(b, &mut p)?, uleb(b, &mut p)?];
        self.steps = self
            .steps
            .checked_sub(fields + counts[0] + counts[1])
            .context("class limit")?;
        for _ in 0..fields {
            uleb(b, &mut p)?;
            uleb(b, &mut p)?;
        }
        for n in counts {
            let mut idx = 0;
            for _ in 0..n {
                idx += uleb(b, &mut p)?;
                uleb(b, &mut p)?;
                let code = uleb(b, &mut p)?;
                let m = self.methods.get_mut(idx).context("bad method")?;
                m.used = true;
                c.banking_keyword |= m.bank;
                if code != 0 {
                    self.code(code, c)?
                }
            }
        }
        Ok(())
    }
    fn code(&mut self, p: usize, c: &mut Class) -> Result<()> {
        let len = int(self.b, p + 12)?;
        self.steps = self.steps.checked_sub(len).context("instruction limit")?;
        let mut b = part(self.b, p + 16, len * 2)?;
        while !b.is_empty() {
            let w = width(b)? * 2;
            ensure!(w <= b.len(), "short instruction");
            match b[0] {
                0x1a | 0x1b => {
                    let idx = if b[0] == 0x1a {
                        word(b, 2)?
                    } else {
                        int(b, 2)?
                    };
                    let s = get(self.strings, idx)?;
                    c.banking_keyword |= self.bank[idx];
                    if s.len() <= 220 && (s.starts_with("https://") || s.starts_with("http://")) {
                        self.charge(s.len() + 8)?;
                        if c.strings.insert(s.into()) {
                            self.memory.reserve(s.len() + 32)?;
                        }
                    }
                }
                0x13 => c.overlay_type |= word(b, 2)? == 2038,
                0x14 => c.overlay_type |= int(b, 2)? == 2038,
                0x6e..=0x72 | 0x74..=0x78 | 0xfa | 0xfb => {
                    let m = self.methods.get_mut(word(b, 2)?).context("bad invoke")?;
                    m.used = true;
                    c.banking_keyword |= m.bank;
                    if m.interesting {
                        let (owner, name) = (m.owner, m.name);
                        self.charge(owner.len() + name.len() + 8)?;
                        if c.calls.insert(format!("{}.{}", class_name(owner), name)) {
                            self.memory.reserve(owner.len() + name.len() + 32)?;
                        }
                    }
                }
                _ => {}
            }
            b = &b[w..];
        }
        Ok(())
    }
}
pub fn parse(e: &Entry, bank: &Regex, memory: &Memory) -> Result<Dex> {
    parse_bytes(&e.read()?, bank, memory)
}
pub fn parse_bytes(b: &[u8], bank: &Regex, memory: &Memory) -> Result<Dex> {
    ensure!(b.starts_with(b"dex\n"), "bad DEX header");
    let strings = strings(b, memory)?;
    let types = table(b, 64, 4, 65536)?;
    let typ = |id| get(&strings, int(types, id * 4)?);
    let mut r = Reader {
        b,
        memory,
        strings: &strings,
        methods: vec![],
        bank: strings.iter().map(|s| bank.is_match(s)).collect(),
        budget: 24 * MB,
        steps: b.len() + 100_000,
    };
    let mut out = Dex::default();
    for m in table(b, 88, 8, 65536)?.as_chunks::<8>().0 {
        let owner_index = int(types, word(m, 0)? * 4)?;
        let owner = get(&strings, owner_index)?;
        let name_index = int(m, 4)?;
        let name = get(&strings, name_index)?;
        ensure!(owner.len() + name.len() <= 8192, "method name limit");
        let interesting = matches!(
            name,
            "sendTextMessage"
                | "sendMultipartTextMessage"
                | "forName"
                | "getDeclaredMethod"
                | "invoke"
                | "getMessageBody"
                | "createFromPdu"
                | "addView"
                | "canDrawOverlays"
        ) || owner.ends_with("SSLSocketFactory;")
            || name == "<init>"
                && (owner.ends_with("DexClassLoader;")
                    || owner.ends_with("Socket;")
                    || owner.ends_with("WindowManager$LayoutParams;"));
        r.methods.push(Method {
            owner,
            name,
            interesting,
            bank: r.bank[owner_index] || r.bank[name_index],
            used: false,
        });
    }
    for def in table(b, 96, 32, 65536)?.as_chunks::<32>().0 {
        let name_index = int(types, int(def, 0)? * 4)?;
        let name = get(&strings, name_index)?;
        let parent = int(def, 8)?;
        let sup = if parent == 0xffffffff {
            ""
        } else {
            typ(parent)?
        };
        r.charge(name.len() + sup.len() + 64)?;
        // Many classes may share one long name, but each keeps its own copy.
        memory.reserve(name.len() + sup.len() + 128)?;
        let mut c = Class {
            name: class_name(name),
            superclass: class_name(sup),
            banking_keyword: r.bank[name_index],
            ..Class::default()
        };
        r.data(int(def, 24)?, &mut c)?;
        out.classes.push(c)
    }
    for m in r.methods.iter().filter(|m| m.used) {
        match (m.owner, m.name) {
            ("Ljava/lang/Runtime;", "exec") => {
                out.apis.insert("Runtime.exec");
            }
            ("Ljava/lang/ProcessBuilder;", "start") => {
                out.apis.insert("ProcessBuilder.start");
            }
            ("Ljava/lang/System;", "loadLibrary") => {
                out.apis.insert("System.loadLibrary");
            }
            _ => {}
        }
        for label in [
            "addJavascriptInterface",
            "DexClassLoader",
            "PathClassLoader",
        ] {
            if m.name.contains(label) || m.owner.contains(label) {
                out.apis.insert(label);
            }
        }
        out.reflection |= [
            "forName",
            "getDeclaredMethod",
            "getDeclaredField",
            "getDeclaredConstructor",
            "invoke",
            "newInstance",
            "setAccessible",
        ]
        .iter()
        .any(|x| m.name.contains(x));
    }
    out.strings = strings;
    Ok(out)
}

#[cfg(test)]
pub fn string_pool(data: &[&[u8]], memory: &Memory) -> Result<Vec<String>> {
    let mut b = vec![0; 64 + data.len() * 4];
    b[56..60].copy_from_slice(&(data.len() as u32).to_le_bytes());
    b[60..64].copy_from_slice(&64u32.to_le_bytes());
    for (i, s) in data.iter().enumerate() {
        let at = b.len() as u32;
        b[64 + i * 4..68 + i * 4].copy_from_slice(&at.to_le_bytes());
        b.push(1); // UTF-16 length, which the reader does not trust
        b.extend(*s);
    }
    strings(&b, memory)
}

pub fn obfuscation(strings: &[String]) -> f64 {
    let mut count = 0;
    let mut sum = 0.;
    for s in strings
        .iter()
        .filter(|s| !s.starts_with("http") && s.chars().take(7).count() == 7)
        .take(200)
    {
        let mut freq = HashMap::new();
        let mut n = 0;
        for c in s.chars() {
            *freq.entry(c).or_insert(0) += 1;
            n += 1
        }
        sum += crate::entropy(freq.into_values(), n) / (n as f64).log2();
        count += 1;
    }
    (sum / f64::from(count.max(1)) * 10000.).round_ties_even() / 10000.
}
/// A DEX whose `count` classes all have the one type name given.
#[cfg(test)]
pub fn same_named_classes(name: &str, count: u32) -> Vec<u8> {
    let mut b = vec![0; 0x70];
    b[..4].copy_from_slice(b"dex\n");
    let defs = 0x78 + 32 * count;
    for (at, n, offset) in [(56, 1, 0x70), (64, 1, 0x74), (96, count, 0x78)] {
        b[at..at + 4].copy_from_slice(&u32::to_le_bytes(n));
        b[at + 4..at + 8].copy_from_slice(&u32::to_le_bytes(offset));
    }
    b.extend(defs.to_le_bytes());
    b.extend([0; 4]);
    for _ in 0..count {
        let mut def = [0; 32];
        def[8..12].fill(0xff);
        b.extend(def);
    }
    b.push(1);
    b.extend(name.as_bytes());
    b.push(0);
    b
}
