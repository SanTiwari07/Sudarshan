use crate::{archive::*, resources::*};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    borrow::Cow,
    collections::{BTreeMap, HashSet},
};

#[derive(Default, Serialize)]
struct Filter {
    actions: Vec<String>,
    categories: Vec<String>,
    data: Vec<BTreeMap<String, String>>,
}
#[derive(Default, Serialize)]
struct Component {
    kind: String,
    name: String,
    permission: String,
    exported: Option<bool>,
    enabled: bool,
    intent_filters: Vec<Filter>,
    attributes: BTreeMap<String, String>,
}
#[derive(Default, Serialize)]
struct Manifest {
    package_name: String,
    version_name: Option<String>,
    version_code: Option<String>,
    min_sdk: Option<String>,
    target_sdk: Option<String>,
    app_label: String,
    permissions: Vec<String>,
    components: Vec<Component>,
    #[serde(skip)]
    has_application: bool,
    uri_schemes: Vec<String>,
    has_accessibility_abuse: bool,
}

impl Manifest {
    fn start(
        &mut self,
        tag: &str,
        parent: &str,
        a: BTreeMap<String, String>,
        texts: [Option<String>; 2],
    ) {
        let name = a.get("name").cloned().unwrap_or_default();
        let [version, label] = texts;
        match tag {
            "manifest" => {
                self.package_name = a.get("package").cloned().unwrap_or_default();
                self.version_name = version;
                self.version_code = a.get("versionCode").cloned();
            }
            // Android reads the first one only.
            "application" if parent == "manifest" && !self.has_application => {
                self.has_application = true;
                self.app_label = label.unwrap_or_default();
            }
            "uses-sdk" => {
                self.min_sdk = a.get("minSdkVersion").cloned();
                self.target_sdk = a.get("targetSdkVersion").cloned();
            }
            "uses-permission" | "uses-permission-sdk-23" | "uses-permission-sdk-m"
                if !name.is_empty() =>
            {
                self.permissions.push(name)
            }
            "service" | "receiver" | "provider" | "activity" | "activity-alias"
                if parent == "application" && !name.is_empty() =>
            {
                let name = if name.starts_with('.') {
                    format!("{}{name}", self.package_name)
                } else if !name.contains('.') {
                    format!("{}.{name}", self.package_name)
                } else {
                    name
                };
                let permission = a.get("permission").cloned().unwrap_or_default();
                if tag == "service"
                    && permission
                        .to_ascii_uppercase()
                        .contains("BIND_ACCESSIBILITY_SERVICE")
                {
                    self.has_accessibility_abuse = true;
                }
                self.components.push(Component {
                    kind: tag.into(),
                    name,
                    permission,
                    exported: a.get("exported").and_then(|s| s.parse().ok()),
                    enabled: a.get("enabled").is_none_or(|s| s != "false"),
                    intent_filters: vec![],
                    attributes: a,
                });
            }
            "intent-filter"
                if matches!(
                    parent,
                    "activity" | "service" | "receiver" | "provider" | "activity-alias"
                ) =>
            {
                if let Some(c) = self.components.last_mut() {
                    c.intent_filters.push(Filter::default())
                }
            }
            _ if parent == "intent-filter" => {
                if let Some(c) = self.components.last_mut()
                    && let Some(f) = c.intent_filters.last_mut()
                {
                    match tag {
                        "action" => {
                            if c.kind == "service"
                                && name.to_ascii_lowercase().contains("accessibilityservice")
                            {
                                self.has_accessibility_abuse = true;
                            }
                            f.actions.push(name)
                        }
                        "category" => f.categories.push(name),
                        "data" => {
                            if let Some(s) = a.get("scheme") {
                                self.uri_schemes.push(s.clone())
                            }
                            f.data.push(a)
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    fn finish(mut self) -> Result<Value> {
        ensure!(
            !self.package_name.is_empty() && self.package_name.len() <= 1024,
            "invalid package"
        );
        self.permissions.sort();
        self.permissions.dedup();
        self.uri_schemes.sort();
        self.uri_schemes.dedup();
        let mut main = "";
        let mut services = Vec::new();
        let mut activities = vec![];
        let mut receivers = vec![];
        let mut providers = vec![];
        for c in &self.components {
            match c.kind.as_str() {
                "activity" | "activity-alias" => {
                    activities.push(&c.name);
                    if main.is_empty()
                        && c.enabled
                        && c.intent_filters.iter().any(|f| {
                            f.actions.iter().any(|s| s == "android.intent.action.MAIN")
                                && f.categories.iter().any(|s| {
                                    s == "android.intent.category.LAUNCHER"
                                        || s == "android.intent.category.LEANBACK_LAUNCHER"
                                })
                        })
                    {
                        main = &c.name;
                    }
                }
                "service" => services.push(
                    json!({"name":c.name,"permission":c.permission,"exported":c.exported,
                    "actions":c.intent_filters.iter().flat_map(|f|&f.actions).collect::<Vec<_>>()}),
                ),
                "receiver" => receivers.push(&c.name),
                "provider" => providers.push(&c.name),
                _ => {}
            }
        }
        let mut result = serde_json::to_value(&self)?;
        result["main_activity"] = json!(main);
        result["activities"] = json!(activities);
        result["services"] = json!(services);
        result["receivers"] = json!(receivers);
        result["providers"] = json!(providers);
        Ok(result)
    }
}
fn valid(s: &str) -> bool {
    !s.is_empty() && s.len() < 512 && s.chars().all(|c| c.is_alphanumeric() || "_-.".contains(c))
}

/// Android goes by the number of an attribute, not by its name.
fn known_attribute(id: usize) -> Option<&'static str> {
    Some(match id {
        0x0101_0001 => "label",
        0x0101_0003 => "name",
        0x0101_0006 => "permission",
        0x0101_000e => "enabled",
        0x0101_0010 => "exported",
        0x0101_0027 => "scheme",
        0x0101_014f => "text",
        0x0101_0150 => "hint",
        0x0101_020c => "minSdkVersion",
        0x0101_0220 => "inputType",
        0x0101_021b => "versionCode",
        0x0101_021c => "versionName",
        0x0101_0270 => "targetSdkVersion",
        _ => return None,
    })
}

pub fn decode(bytes: &[u8], res: &Resources, manifest: bool) -> Result<(String, Value)> {
    let (_, mut p, b) = chunk(bytes, 0)?;
    let mut strings = Pool::default();
    let mut room = 16 * MB;
    // The number of each attribute name, for the first strings of the pool.
    let mut ids: &[u8] = &[];
    // Text read, which may be more than what is written: some is not allowed.
    let mut text = 0;
    let most = if manifest { 16 * MB } else { 2 * MB };
    let mut xml = String::new();
    let mut stack: Vec<String> = vec![];
    let mut info = Manifest::default();
    let mut junk = 0;
    let mut count = 0;
    while p < b.len() {
        // Some packers insert garbage between well-formed XML nodes.
        let Ok((kind, h, node)) = chunk(b, p) else {
            junk += 1;
            ensure!(junk <= 65536, "too much XML junk");
            p += 1;
            continue;
        };
        p += node.len();
        count += 1;
        ensure!(count < 150_000, "XML node limit");
        match kind {
            // Android takes the last ones before the first element.
            1 if xml.is_empty() => {
                drop(std::mem::take(&mut strings));
                strings = Pool::parse(node, &mut room)?
            }
            0x180 if xml.is_empty() => ids = node.get(h..).unwrap_or(&[]),
            0x102 => {
                // Android itself shows a screen nested over a hundred deep.
                ensure!(stack.len() < 300, "XML depth limit");
                let tag = strings.get(int(node, h + 4)?)?;
                let tag = if valid(tag) { tag } else { "unknown" };
                xml.push('<');
                xml.push_str(tag);
                if stack.is_empty() {
                    xml.push_str(" xmlns:android=\"http://schemas.android.com/apk/res/android\" xmlns:app=\"http://schemas.android.com/apk/res-auto\"")
                }
                let base = h + word(node, h + 8)?;
                let stride = word(node, h + 10)?;
                let n = word(node, h + 12)?;
                ensure!(n <= 1024 && stride >= 20, "bad XML attributes");
                let mut attrs = BTreeMap::new();
                let mut ranks = BTreeMap::new();
                let mut seen = HashSet::new();
                let mut texts = [None, None];
                for j in 0..n {
                    let a = part(node, base + j * stride, 20)?;
                    let ns = strings.get(int(a, 0)?).unwrap_or_default();
                    let index = int(a, 4)?;
                    let known = int(ids, index * 4).ok().and_then(known_attribute);
                    let key = strings.get(index)?;
                    let key = known.unwrap_or(key.strip_prefix("android:").unwrap_or(key));
                    // Of two with one name, the manifest means Android's own.
                    let (prefix, rank) = match ns {
                        _ if known.is_some() => ("android:", 3),
                        "http://schemas.android.com/apk/res/android" => ("android:", 2),
                        "" => ("", if key == "package" { 4 } else { 1 }),
                        _ => ("app:", 0),
                    };
                    if !valid(key) || !seen.insert((prefix, key)) {
                        continue;
                    }
                    let (kind, data) = (a[15] as usize, int(a, 16)?);
                    let value = if kind == 3 {
                        Cow::Borrowed(strings.get(data)?)
                    } else {
                        res.value(kind, data, &strings)?.into()
                    };
                    ensure!(value.len() <= 256 * 1024, "XML value limit");
                    text += value.len();
                    ensure!(text <= most, "XML expansion limit");
                    xml.push_str(&format!(" {prefix}{key}=\"{}\"", escape(&value)));
                    ensure!(xml.len() <= most, "XML expansion limit");
                    if !manifest || ranks.get(key).is_some_and(|&old| old >= rank) {
                        continue;
                    }
                    if let Some(i) = ["versionName", "label"].iter().position(|&k| k == key) {
                        let shown = res.resolve(data).filter(|_| kind == 1);
                        let shown = shown.unwrap_or(&value);
                        ensure!(shown.len() <= 256 * 1024, "XML value limit");
                        text += shown.len();
                        texts[i] = Some(shown.to_owned());
                    }
                    ranks.insert(key, rank);
                    attrs.insert(key.to_string(), value.into_owned());
                }
                if manifest {
                    if tag == "manifest" {
                        ensure!(
                            attrs.get("package").is_some_and(|s| s.len() <= 1024),
                            "missing package"
                        )
                    }
                    info.start(tag, stack.last().map_or("", String::as_str), attrs, texts);
                    ensure!(info.components.len() <= 10_000, "component limit");
                }
                stack.push(tag.to_string());
                xml.push_str(">\n");
            }
            0x103 => {
                let name = stack.pop().context("unbalanced XML")?;
                xml.push_str(&format!("</{name}>\n"))
            }
            0x104 => {
                let value = strings.get(int(node, h)?)?;
                ensure!(value.len() <= 256 * 1024, "XML value limit");
                text += value.len();
                ensure!(text <= most, "XML expansion limit");
                xml.push_str(&escape(value))
            }
            _ => {}
        }
        ensure!(xml.len() <= most, "XML expansion limit");
    }
    ensure!(stack.is_empty() && !xml.is_empty(), "incomplete XML");
    let result = if manifest {
        info.finish()?
    } else {
        Value::Null
    };
    Ok((xml, result))
}
