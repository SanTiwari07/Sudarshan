"""Native analyzer contract and bounded corruption tests on benign input."""
import hashlib
import json
import random
import struct
import subprocess
import zipfile
from pathlib import Path
from unittest.mock import Mock

import pytest

from sudarshan_core.analyzers import apk_analyzer, native_static
from sudarshan_core.engines.jadx_engine import JadxEngine, _FRAUD_PATTERNS
from sudarshan_core.models.schemas import AndroguardOutput, StaticAnalysisFlags

BASE = Path(__file__).resolve().parents[1] / "apks" / "BASE-01-SBI.apk"
native = pytest.mark.skipif(not native_static.find_binary(), reason="build rust-engine --release first")
benign = pytest.mark.skipif(not BASE.is_file(), reason="reference APK unavailable")


def test_native_failure_is_visible(tmp_path, caplog, monkeypatch):
    apk = tmp_path / "synthetic.apk"
    apk.touch()
    monkeypatch.setattr(native_static, "find_binary", lambda: None)
    fallback = Mock(return_value=AndroguardOutput(
        package_name="example.test", permissions=[], flags=StaticAnalysisFlags()
    ))
    monkeypatch.setattr(apk_analyzer, "_androguard_analysis", fallback)
    result = apk_analyzer.analyze_apk(str(apk))
    fallback.assert_called_once()
    assert result.engine == "androguard"
    assert "sudarshan-static not found" in caplog.text


def test_injected_analyzer(tmp_path, monkeypatch):
    apk = tmp_path / "fake.apk"
    apk.touch()
    fake = Mock()
    fake.get_package.return_value = "example.test"
    fake.get_permissions.return_value = []
    fake.get_services.return_value = []
    fake.get_app_name.return_value = "Test"
    fake.get_androidversion_name.return_value = "4"
    monkeypatch.setattr(apk_analyzer, "AnalyzeAPK", lambda p: (fake, [], None))
    monkeypatch.setattr(native_static, "scan", lambda p, **_: pytest.fail("unexpected native scan"))
    assert apk_analyzer.analyze_apk(str(apk)).engine == "androguard"


def test_timeout(monkeypatch):
    monkeypatch.setenv("SUDARSHAN_STATIC_BIN", "override")
    def timeout(args, **kwargs):
        assert args[0] == "override"
        assert 0 < kwargs["timeout"] <= 30
        raise subprocess.TimeoutExpired(args, 30)
    monkeypatch.setattr(subprocess, "run", timeout)
    with pytest.raises(native_static.NativeError, match="timed out"):
        native_static.read_manifest("synthetic.apk")


def test_class_rules(monkeypatch):
    monkeypatch.delenv("SUDARSHAN_ENABLE_JADX", raising=False)
    fact = dict(name="test.MyService", superclass="android.accessibilityservice.AccessibilityService",
                calls=["dalvik.system.DexClassLoader.<init>", "android.telephony.SmsManager.sendTextMessage"],
                strings=["https://example.test/path"], banking_keyword=False, overlay_type=False)
    monkeypatch.setattr(native_static, "scan", lambda p: {"classes": [fact]})
    result = JadxEngine().analyze("fake.apk")
    assert result.dynamic_load_hits == ["DYNAMIC_CLASS_LOAD:test.MyService"]
    assert result.fraud_class_hits == ["ACCESSIBILITY_SERVICE:test.MyService", "SMS_RECEIVER:test.MyService"]
    assert result.suspicious_strings == fact["strings"]
    bank = dict(_FRAUD_PATTERNS)["BANKING_KEYWORD"]
    assert bank.search("com.sbi.app") and bank.search("axis")
    assert not bank.search("MotionAxis getSbiCount axis123")


@native
@benign
@pytest.mark.skipif(not native_static.find_binary(), reason="rust-engine is not built")
def test_manifest_and_scan():
    m = native_static.read_manifest(BASE)
    assert m.main_activity == "com.baseline.sbi.MainActivity"
    assert m.app_label == "YONO SBI" and m.version_name == "1.0"
    assert len(m.certificate["sha256"]) == 64
    data = native_static.scan(BASE)
    assert data["sha256"] == hashlib.sha256(BASE.read_bytes()).hexdigest()
    assert data["certificate"] == m.certificate
    assert data["obfuscation_score"] == 0.7011
    assert data["dangerous_apis_found"] == ["addJavascriptInterface"]
    assert data["classes"] and data["string_count"] > 1000


@native
@pytest.mark.skipif(not native_static.find_binary(), reason="rust-engine is not built")
def test_v1_and_v3_certificates_agree(tmp_path):
    sample = BASE.parents[1] / "fixtures" / "Vulnerable" / "InsecureBankv2.apk"
    if not sample.is_file():
        pytest.skip("reference APK unavailable")
    # Repacking drops the v2/v3 block while retaining the v1 CMS envelope.
    target = tmp_path / "v1.apk"
    with zipfile.ZipFile(sample) as src, zipfile.ZipFile(target, "w") as dest:
        for name in src.namelist():
            if name in ("AndroidManifest.xml", "resources.arsc") or name.endswith(".RSA"):
                dest.writestr(name, src.read(name))
    v1 = native_static.read_manifest(target).certificate
    v3 = native_static.read_manifest(sample).certificate
    assert v1["scheme"] == "v1" and v3["scheme"] == "v3"
    assert v1["sha256"] == v3["sha256"]


def _manifest():
    """Minimal AXML with an accessibility guard and a junk byte before the root."""
    pool = []
    def index(s):
        if s not in pool:
            pool.append(s)
        return pool.index(s)

    def node(tag, **attrs):
        i = index(tag)
        pairs = b"".join(struct.pack("<IIIHBBI", 0xffffffff, index(k), index(v), 8, 0, 3, index(v))
                         for k, v in attrs.items())
        start = struct.pack("<HHIIIIIHHHHHH", 0x102, 16, 36+len(pairs), 1, 0, 0xffffffff, i,
                            20, 20, len(attrs), 0, 0, 0)
        end = struct.pack("<HHIIIII", 0x103, 16, 24, 1, 0, 0xffffffff, i)
        return start + pairs, end

    nodes = [node("manifest", package="org.example"), node("application", label="Example"),
             node("service", name=".Reader", permission="android.permission.BIND_ACCESSIBILITY_SERVICE")]
    content = b"x" + b"".join(n[0] for n in nodes) + b"".join(n[1] for n in reversed(nodes))
    offsets = b""
    strings = b""
    for s in pool:
        offsets += struct.pack("<I", len(strings))
        strings += bytes([len(s), len(s)]) + s.encode() + b"\0"
    size = 28 + len(offsets) + len(strings)
    table = struct.pack("<HHIIIIII", 1, 28, size, len(pool), 0, 256, 28+len(offsets), 0)
    return struct.pack("<HHI", 3, 8, 8+size+len(content)) + table + offsets + strings + content


@native
@pytest.mark.skipif(not native_static.find_binary(), reason="rust-engine is not built")
def test_guard_traversal_duplicates_and_false_flags(tmp_path):
    apk = tmp_path / "test.apk"
    with zipfile.ZipFile(apk, "w", compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr("AndroidManifest.xml", _manifest())
        z.writestr("assets/../../outside.js", "data")
        z.writestr("assets/..\\..\\windows.js", "data")
        z.writestr("assets/page.html", "one")
        with pytest.warns(UserWarning):
            z.writestr("assets/page.html", "two")
        z.writestr("assets/nested.bin", b"dex\n" + bytes(65536))
    b = bytearray(apk.read_bytes())
    off = b.index(b"PK\x01\x02")
    struct.pack_into("<HH", b, off+8, 1, 99)
    struct.pack_into("<HH", b, 6, 1, 99)
    apk.write_bytes(b)
    dest = tmp_path / "out"
    result = native_static.scan(apk, decode_dir=dest)
    assert result["has_accessibility_abuse"]
    assert "Nested DEX" in result["concealment_evidence"][0]
    assert native_static.read_manifest(apk).services[0].name == "org.example.Reader"
    assert not (tmp_path / "outside.js").exists()
    assert not (tmp_path / "windows.js").exists()
    assert (dest / "assets/page.html").read_text() == "one"
    with pytest.raises(native_static.NativeError):
        native_static.scan(apk, decode_dir=dest)
    struct.pack_into("<I", b, off+24, 0xffffffff)
    apk.write_bytes(b)
    with pytest.raises(native_static.NativeError, match="limit"):
        native_static.scan(apk)


@native
@benign
@pytest.mark.skipif(not native_static.find_binary(), reason="rust-engine is not built")
def test_bounded_corruption(tmp_path):
    raw = BASE.read_bytes()
    rng = random.Random(317)
    apk = tmp_path / "mutant.apk"
    for i in range(32):
        if i < 8:
            data = raw[:len(raw)*i//8]
        else:
            data = bytearray(raw)
            for _ in range(1 + i % 5):
                data[rng.randrange(len(data))] ^= 1 << rng.randrange(8)
        apk.write_bytes(data)
        proc = subprocess.run([native_static.find_binary(), "scan", apk], capture_output=True, timeout=10)
        assert proc.returncode in (0, 1)
        assert b"panicked" not in proc.stderr
        assert ("error" in json.loads(proc.stdout)) == bool(proc.returncode)



def _fact(name, *calls, **extra):
    return {"name": name, "superclass": "java.lang.Object", "calls": list(calls),
            "strings": [], "overlay_type": False, "banking_keyword": False, **extra}


def test_library_code_does_not_hide_the_samples_own_classes():
    from sudarshan_core.engines.jadx_engine import _class_findings

    libraries = [_fact(f"androidx.lib.C{i}", "java.lang.Class.forName",
                       "android.view.WindowManager.addView") for i in range(80)]
    own = [_fact(f"com.evil.R{i}", "java.lang.Class.forName") for i in range(80)]
    thief = _fact("com.evil.Thief", "android.telephony.SmsMessage.getMessageBody")
    hits = _class_findings(libraries + own + [thief]).fraud_class_hits
    assert hits[0] == "OTP_HARVEST:com.evil.Thief"
    assert not [h for h in hits if "androidx" in h]


def test_a_sample_cannot_hide_behind_a_library_name():
    from sudarshan_core.engines.jadx_engine import _class_findings

    thief = _fact("androidx.core.Thief", "android.telephony.SmsMessage.getMessageBody")
    assert _class_findings([thief]).fraud_class_hits == ["OTP_HARVEST:androidx.core.Thief"]


@native
@pytest.mark.parametrize("name", ["InsecureBankv2", "DamnVulnerableBank"])
def test_androguard_fallback_agrees_with_the_rust_scan(name):
    sample = BASE.parents[1] / "fixtures" / "Vulnerable" / f"{name}.apk"
    if not sample.is_file() or apk_analyzer.AnalyzeAPK is None:
        pytest.skip("reference APK or androguard unavailable")
    rust = apk_analyzer._native_analysis(str(sample))
    fallback = apk_analyzer._androguard_analysis(str(sample))
    assert {"DexClassLoader", "PathClassLoader"} & set(fallback.flags.dangerous_apis_found)
    assert rust.flags.hardcoded_urls_ips
    assert rust.flags == fallback.flags
    assert rust.suspicious_strings == fallback.suspicious_strings
