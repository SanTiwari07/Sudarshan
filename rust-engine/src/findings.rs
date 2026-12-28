//! Class-level fraud findings, labelled as the JADX source rules label them.
use crate::dex::Class;
use serde::Serialize;
use std::collections::HashSet;

/// What ordinary library code does. Reported for the app's own classes only:
/// AndroidX alone filled the list and pushed the sample off it. The other
/// labels are reported wherever they appear, because a sample can name its
/// classes anything it likes.
const COMMON: [&str; 4] = [
    "REFLECTION_INVOKE",
    "BANKING_KEYWORD",
    "OVERLAY_DRAW",
    "C2_SOCKET",
];
const LIBRARIES: [&str; 10] = [
    "androidx.",
    "android.support.",
    "kotlin.",
    "kotlinx.",
    "com.google.android.",
    "com.google.common.",
    "com.google.gson.",
    "okhttp3.",
    "okio.",
    "retrofit2.",
];

#[derive(Default, Serialize)]
pub struct Findings {
    pub class_count: usize,
    pub fraud: Vec<String>,
    pub dynamic_load: Vec<String>,
    pub urls: Vec<String>,
}

/// `Class.method` of a fully qualified call.
fn short(call: &str) -> Option<&str> {
    let (class, _) = call.rsplit_once('.')?;
    Some(&call[class.rfind('.').map_or(0, |i| i + 1)..])
}

fn is_url(s: &str) -> bool {
    s.strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
        .is_some_and(|rest| !rest.contains('"') && (8..=200).contains(&rest.chars().count()))
}

fn labels(c: &Class) -> impl Iterator<Item = &'static str> {
    let parent = c.superclass.rsplit('.').next().unwrap_or_default();
    let calls: HashSet<&str> = c.calls.iter().filter_map(|m| short(m)).collect();
    let any = |names: &[&str]| names.iter().any(|n| calls.contains(n));
    let all = |names: &[&str]| names.iter().all(|n| calls.contains(n));
    [
        ("ACCESSIBILITY_SERVICE", parent == "AccessibilityService"),
        ("DEVICE_ADMIN", parent == "DeviceAdminReceiver"),
        (
            "SMS_RECEIVER",
            any(&[
                "SmsManager.sendTextMessage",
                "SmsManager.sendMultipartTextMessage",
            ]),
        ),
        (
            "OVERLAY_WINDOW",
            c.overlay_type && any(&["WindowManager$LayoutParams.<init>"]),
        ),
        (
            "DYNAMIC_CLASS_LOAD",
            any(&["DexClassLoader.<init>", "InMemoryDexClassLoader.<init>"]),
        ),
        (
            "REFLECTION_INVOKE",
            any(&["Class.forName"]) || all(&["Class.getDeclaredMethod", "Method.invoke"]),
        ),
        ("BANKING_KEYWORD", c.banking_keyword),
        (
            "OTP_HARVEST",
            any(&["SmsMessage.getMessageBody", "SmsMessage.createFromPdu"]),
        ),
        (
            "OVERLAY_DRAW",
            any(&["WindowManager.addView", "Settings.canDrawOverlays"]),
        ),
        (
            "C2_SOCKET",
            any(&["Socket.<init>"]) || calls.iter().any(|m| m.starts_with("SSLSocketFactory.")),
        ),
    ]
    .into_iter()
    .filter_map(|(label, matched)| matched.then_some(label))
}

pub fn collect(classes: &[Class]) -> Findings {
    let mut out = Findings {
        class_count: classes.len(),
        ..Findings::default()
    };
    let mut common = vec![];
    for c in classes {
        let library = LIBRARIES.iter().any(|p| c.name.starts_with(p));
        for label in labels(c) {
            let is_common = COMMON.contains(&label);
            if is_common && library {
                continue;
            }
            let (list, limit) = if label == "DYNAMIC_CLASS_LOAD" {
                (&mut out.dynamic_load, 20)
            } else if is_common {
                (&mut common, 50)
            } else {
                (&mut out.fraud, 50)
            };
            if list.len() == limit {
                continue;
            }
            // The DEX format allows names of many megabytes.
            let name = &c.name[..c.name.floor_char_boundary(512)];
            let hit = format!("{label}:{name}");
            if !list.contains(&hit) {
                list.push(hit)
            }
        }
        for s in &c.strings {
            if out.urls.len() < 30 && is_url(s) && !out.urls.contains(s) {
                out.urls.push(s.clone())
            }
        }
    }
    out.fraud.append(&mut common);
    out.fraud.truncate(50);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn class(name: &str, calls: &[&str]) -> Class {
        Class {
            name: name.into(),
            superclass: "java.lang.Object".into(),
            calls: calls.iter().map(|c| c.to_string()).collect(),
            ..Class::default()
        }
    }

    #[test]
    fn every_label_has_a_trigger() {
        let mut c = class(
            "test.MyService",
            &[
                "dalvik.system.DexClassLoader.<init>",
                "android.telephony.SmsManager.sendTextMessage",
                "android.view.WindowManager$LayoutParams.<init>",
                "java.lang.Class.getDeclaredMethod",
                "java.lang.reflect.Method.invoke",
                "android.telephony.SmsMessage.createFromPdu",
                "android.provider.Settings.canDrawOverlays",
                "javax.net.ssl.SSLSocketFactory.createSocket",
            ],
        );
        c.superclass = "android.accessibilityservice.AccessibilityService".into();
        c.overlay_type = true;
        c.banking_keyword = true;
        c.strings.insert("https://example.test/path".into());
        c.strings.insert("https://short".into());
        let r = collect(&[c]);
        assert_eq!(r.dynamic_load, ["DYNAMIC_CLASS_LOAD:test.MyService"]);
        assert_eq!(
            r.fraud,
            [
                "ACCESSIBILITY_SERVICE:test.MyService",
                "SMS_RECEIVER:test.MyService",
                "OVERLAY_WINDOW:test.MyService",
                "OTP_HARVEST:test.MyService",
                "REFLECTION_INVOKE:test.MyService",
                "BANKING_KEYWORD:test.MyService",
                "OVERLAY_DRAW:test.MyService",
                "C2_SOCKET:test.MyService",
            ]
        );
        assert_eq!(r.urls, ["https://example.test/path"]);
        assert_eq!(r.class_count, 1);
    }

    #[test]
    fn half_a_reflection_chain_is_not_a_finding() {
        assert!(
            collect(&[class("a.B", &["java.lang.reflect.Method.invoke"])])
                .fraud
                .is_empty()
        );
    }

    #[test]
    fn repeated_classes_do_not_use_up_the_list() {
        let class = |name: &str| class(name, &["dalvik.system.DexClassLoader.<init>"]);
        let mut classes: Vec<_> = (0..90).map(|_| class("a.Same")).collect();
        classes.extend((0..30).map(|i| class(&format!("a.C{i}"))));
        let hits = collect(&classes).dynamic_load;
        assert_eq!(hits.len(), 20);
        assert_eq!(hits[19], "DYNAMIC_CLASS_LOAD:a.C18");
    }

    #[test]
    fn library_code_does_not_hide_the_samples_own_classes() {
        let mut classes: Vec<_> = (0..80)
            .map(|i| {
                class(
                    &format!("androidx.lib.C{i}"),
                    &[
                        "java.lang.Class.forName",
                        "android.view.WindowManager.addView",
                    ],
                )
            })
            .collect();
        classes.extend(
            (0..80).map(|i| class(&format!("com.evil.R{i}"), &["java.lang.Class.forName"])),
        );
        let otp = ["android.telephony.SmsMessage.getMessageBody"];
        classes.push(class("com.evil.Thief", &otp));
        let hits = collect(&classes).fraud;
        assert_eq!(hits.len(), 50);
        assert_eq!(hits[0], "OTP_HARVEST:com.evil.Thief");
        assert!(!hits.iter().any(|h| h.contains("androidx")));
        // Naming a class like a library does not hide theft.
        assert_eq!(
            collect(&[class("androidx.core.Thief", &otp)]).fraud,
            ["OTP_HARVEST:androidx.core.Thief"]
        );
    }
}
