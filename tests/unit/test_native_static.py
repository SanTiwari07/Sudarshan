"""Native analyzer contract and bounded corruption tests on benign input."""
import hashlib
import json
import random
import struct
import subprocess
import threading
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

from sudarshan_core.analyzers import apk_analyzer, native_static
from sudarshan_core.engines.apktool_engine import ApktoolEngine, resource_facts
from sudarshan_core.engines.jadx_engine import JadxEngine, _FRAUD_PATTERNS
from sudarshan_core.engines.vide.signer_registry import extract_signer_sha256, is_debug_signed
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


def test_fallback_reports_a_class_loader_the_app_defines(tmp_path, monkeypatch):
    apk = tmp_path / "fake.apk"
    apk.touch()
    app = Mock()
    app.get_package.return_value = "example.test"
    app.get_permissions.return_value = []
    app.get_services.return_value = []
    app.get_app_name.return_value = "Test"
    app.get_androidversion_name.return_value = "4"
    method = Mock()
    method.get_method.return_value.get_name.return_value = "load"
    method.get_method.return_value.get_class_name.return_value = "Lcom/evil/MyDexClassLoader;"
    analysis = Mock()
    analysis.get_methods.return_value = [method]
    analysis.get_external_classes.return_value = []
    monkeypatch.setattr(apk_analyzer, "AnalyzeAPK", lambda p: (app, [], analysis))
    assert apk_analyzer.analyze_apk(str(apk)).flags.dangerous_apis_found == ["DexClassLoader"]


def test_timeout(monkeypatch):
    monkeypatch.setenv("SUDARSHAN_STATIC_BIN", "override")
    def timeout(args, **kwargs):
        assert args[0] == "override"
        assert 0 < kwargs["timeout"] <= 30
        raise subprocess.TimeoutExpired(args, 30)
    monkeypatch.setattr(subprocess, "run", timeout)
    with pytest.raises(native_static.NativeError, match="timed out"):
        native_static.read_manifest("synthetic.apk")


def test_class_findings_reach_the_jadx_result(monkeypatch):
    monkeypatch.delenv("SUDARSHAN_ENABLE_JADX", raising=False)
    findings = {"class_count": 3, "fraud": ["SMS_RECEIVER:a.B"], "dynamic_load": ["DYNAMIC_CLASS_LOAD:a.B"],
                "urls": ["https://example.test/path"]}
    monkeypatch.setattr(native_static, "scan", lambda p: {"class_findings": findings})
    result = JadxEngine().analyze("fake.apk")
    assert result.available and result.decompiled_class_count == 3
    assert result.fraud_class_hits == findings["fraud"]
    assert result.dynamic_load_hits == findings["dynamic_load"]
    assert result.suspicious_strings == findings["urls"]


def test_source_banking_keyword_needs_a_whole_word():
    bank = dict(_FRAUD_PATTERNS)["BANKING_KEYWORD"]
    assert bank.search("com.sbi.app") and bank.search("axis")
    assert not bank.search("MotionAxis getSbiCount axis123")


def _counting_run(monkeypatch, replies):
    calls = []

    def run(args, **_kwargs):
        calls.append(args)
        time.sleep(0.05)
        code, out = replies[min(len(calls), len(replies)) - 1]
        return Mock(returncode=code, stdout=out, stderr=b"")

    monkeypatch.setenv("SUDARSHAN_STATIC_BIN", "override")
    monkeypatch.setattr(subprocess, "run", run)
    return calls


def test_stages_share_one_scan(tmp_path, monkeypatch):
    apk = tmp_path / "a.apk"
    apk.write_bytes(b"one")
    calls = _counting_run(monkeypatch, [(0, b'{"package_name": "a.b", "permissions": []}')])
    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(native_static.scan, [apk] * 4))
    assert len(calls) == 1
    results[0]["permissions"].append("changed")
    assert native_static.scan(apk)["permissions"] == []
    apk.write_bytes(b"another file")
    native_static.scan(apk)
    assert len(calls) == 2


@pytest.mark.parametrize("reply", [(1, b'{"error": "busy"}'), (0, b'truncated{'), (0, b'{"other": 1}')])
def test_failed_scans_are_retried(tmp_path, monkeypatch, reply):
    apk = tmp_path / "a.apk"
    apk.write_bytes(b"one")
    calls = _counting_run(monkeypatch, [reply, (0, b'{"package_name": "a.b"}')])
    with pytest.raises(native_static.NativeError):
        native_static.scan(apk)
    assert native_static.scan(apk)["package_name"] == "a.b"
    assert len(calls) == 2


def test_an_interrupt_stays_in_its_own_thread(tmp_path, monkeypatch):
    apk = tmp_path / "a.apk"
    apk.write_bytes(b"one")
    started = threading.Event()

    def run(*_args):
        started.set()
        time.sleep(0.2)
        raise KeyboardInterrupt

    monkeypatch.setattr(native_static, "_run", run)
    with ThreadPoolExecutor(2) as pool:
        owner = pool.submit(native_static.scan, apk)
        started.wait(5)
        waiter = pool.submit(native_static.scan, apk)
        assert isinstance(owner.exception(), KeyboardInterrupt)
        assert isinstance(waiter.exception(), native_static.NativeError)


def test_a_file_replaced_during_its_scan_is_not_cached(tmp_path, monkeypatch):
    apk = tmp_path / "a.apk"
    apk.write_bytes(b"one")

    def run(*_args):
        apk.write_bytes(b"another file")
        return b'{"package_name": "a.b"}'

    monkeypatch.setattr(native_static, "_run", run)
    with pytest.raises(native_static.NativeError, match="changed"):
        native_static.scan(apk)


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
    assert data["class_findings"]["class_count"] > 100 and data["string_count"] > 1000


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
    result = native_static.scan(apk)
    native_static.decode(apk, dest)
    assert result["has_accessibility_abuse"]
    assert "Nested DEX" in result["concealment_evidence"][0]
    assert native_static.read_manifest(apk).services[0].name == "org.example.Reader"
    assert not (tmp_path / "outside.js").exists()
    assert not (tmp_path / "windows.js").exists()
    assert (dest / "assets/page.html").read_text() == "one"
    with pytest.raises(native_static.NativeError):
        native_static.decode(apk, dest)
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
    assert rust.certificate == fallback.certificate


@benign
def test_the_signer_is_known_without_the_rust_scanner(monkeypatch):
    if apk_analyzer.AnalyzeAPK is None:
        pytest.skip("androguard unavailable")
    monkeypatch.setattr(native_static, "find_binary", lambda: None)
    signer = apk_analyzer.analyze_apk(str(BASE)).certificate
    assert is_debug_signed(signer)
    assert len(extract_signer_sha256(signer)) == 64


def test_mobsf_cannot_clear_a_flag():
    from sudarshan_core.services.mobsf_client import MobSFClient

    ours = {
        "has_accessibility_abuse": True, "has_sms_read_write": False, "obfuscation_score": 0.4,
        "indian_bank_packages_found": ["com.sbi"], "hardcoded_urls_ips": ["http://a.test"],
    }
    report = {"permissions": {"android.permission.READ_SMS": {}}, "urls": ["http://a.test", "http://b.test"]}
    merged = MobSFClient().merge_flags(ours, report)
    assert merged["has_accessibility_abuse"] and merged["has_sms_read_write"]
    assert merged["obfuscation_score"] == 0.4
    assert merged["indian_bank_packages_found"] == ["com.sbi"]
    assert merged["hardcoded_urls_ips"] == ["http://a.test", "http://b.test"]


def _apk_with(path, files):
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr("AndroidManifest.xml", _manifest())
        for name, data in files.items():
            z.writestr(name, data)
    return path


@native
def test_decode_reports_what_the_unwritten_files_say(tmp_path):
    rng = random.Random(3)
    words = ["#ff1B4AA0", "#abcdef", "#12345", "http://1.2.3.4/a", "HTTP://pay.example.xyz", "https://bank.com",
             "http://a.top", "AccessibilityService", "android.permission.SEND_SMS", "system_alert_window", "\u00e9", "\n"]
    files = {
        f"res/{rng.choice(['layout', 'layout-v2', 'drawable', 'xml', 'raw', 'values', 'values-hi'])}/"
        f"{rng.choice(['a', 'b', 'Name'])}{rng.choice(['', i])}.{rng.choice(['xml', 'xml', 'json', 'png', 'txt'])}":
        " ".join(rng.choices(words, k=rng.randrange(9)))
        for i in range(120)
    }
    apk = _apk_with(tmp_path / "a.apk", files)
    facts = native_static.decode(apk, tmp_path / "decoded")
    with zipfile.ZipFile(apk) as z:
        z.extractall(tmp_path / "all")
    assert facts.pop("unreadable_files") == 0
    assert facts == resource_facts(tmp_path / "all")
    assert "HTTP://pay.example.xyz" in facts["suspicious_strings"]
    written = {p.relative_to(tmp_path / "decoded").parts[1] for p in (tmp_path / "decoded/res").rglob("*.*")}
    assert written == {"layout", "layout-v2", "drawable"}


@native
def test_the_constant_pool_is_kept_only_when_it_is_needed(tmp_path):
    native_static.decode(_apk_with(tmp_path / "a.apk", {"classes.dex": b"dex\n"}), tmp_path / "decoded")
    assert (tmp_path / "decoded/classes.dex").is_file()
    if BASE.is_file():
        native_static.decode(BASE, tmp_path / "labels")
        assert not list((tmp_path / "labels").glob("*.dex"))


@native
def test_scripts_are_kept_whatever_they_are_called(tmp_path):
    page = "<script type=module src='./js/main.dat?v=1'></script>"
    page += "<!-- <script x=\" --><script src=\"b.dat\"></script><img src=c.gif><img src=d.svg>"
    files = {"assets/www/i.html": page, "assets/www/js/main.dat": "a", "assets/other.dat": "b", "assets/en.json": "{}",
             "assets/b.dat": "b", "assets/c.gif": b"GIF89a\1\0\1\0", "assets/d.svg": "<svg/>"}
    native_static.decode(_apk_with(tmp_path / "a.apk", files), tmp_path / "a")
    kept = {p.name for p in (tmp_path / "a/assets").rglob("*.*")}
    assert kept == {"i.html", "main.dat.js", "b.dat.js", "en.json"}


def test_one_corrupt_signature_block_does_not_hide_the_signer(monkeypatch):
    from types import SimpleNamespace

    from sudarshan_core.analyzers import apk_analyzer

    class Name:
        native = {"common_name": "Android Debug"}

    class BadDate:
        @property
        def native(self):
            raise ValueError("month must be in 1..12")

    class Cert:
        subject = issuer = Name()
        sha256 = b"\xab" * 32

        def __getitem__(self, _key):
            return {"validity": {"not_before": BadDate(), "not_after": SimpleNamespace(native="2050")}}

    def corrupt():
        raise ValueError("truncated signing block")

    class NoDates(Cert):
        def __getitem__(self, _key):
            raise ValueError("no validity")

    assert apk_analyzer._signer_fields(NoDates())["sha256"] == "ab" * 32
    app = SimpleNamespace(
        get_certificates_v31=corrupt, get_certificates_v3=list,
        get_certificates_v2=lambda: [Cert()], get_certificates_v1=corrupt,
    )
    unsigned = SimpleNamespace(certificate=None)
    monkeypatch.setattr(native_static, "read_manifest", lambda _p: unsigned)
    signer = apk_analyzer._signer("x.apk", app)
    assert signer == {
        "sha256": "ab" * 32, "certificate_sha256": "ab" * 32,
        "subject": "CN=Android Debug", "issuer": "CN=Android Debug", "not_after": "2050",
    }


def _binary_xml(attributes, value):
    """One element whose attributes all repeat ``value``, which is stored once."""
    strings = [value] + [b"a%d" % i for i in range(attributes)]
    data, offsets = b"", []
    for s in strings:
        offsets.append(len(data))
        data += struct.pack("BB", 0x80 | len(s) >> 8, len(s) & 255) * 2 + s + b"\0"
    data += b"\0" * (-len(data) % 4)
    start = 28 + 4 * len(strings)
    pool = struct.pack("<HHIIIIII", 1, 28, start + len(data), len(strings), 0, 256, start, 0)
    pool += struct.pack(f"<{len(offsets)}I", *offsets) + data
    attrs = b"".join(
        struct.pack("<iiiHBBI", -1, i + 1, 0, 8, 0, 3, 0) for i in range(attributes)
    )
    body = pool + struct.pack(
        "<HHIIiiiHHHHHH", 0x102, 16, 36 + len(attrs), 1, -1, -1, 1, 20, 20, attributes, 0, 0, 0
    ) + attrs + struct.pack("<HHIIiii", 0x103, 16, 24, 1, -1, -1, 1)
    return struct.pack("<HHI", 3, 8, 8 + len(body)) + body


@native
def test_small_files_cannot_expand_past_the_decode_limit(tmp_path):
    layout = _binary_xml(3, b"Enter MPIN")
    native_static.decode(_apk_with(tmp_path / "a.apk", {"res/layout/a.xml": layout}), tmp_path / "a")
    assert "Enter MPIN" in (tmp_path / "a/res/layout/a.xml").read_text()
    bomb = _binary_xml(30, b"x" * 30_000)
    apk = _apk_with(tmp_path / "b.apk", {f"res/xml/{i}.xml": bomb for i in range(400)})
    assert apk.stat().st_size < 200_000
    # 400 MB of text. What is past the limit is left out, and that is said.
    assert 100 < native_static.decode(apk, tmp_path / "b")["unreadable_files"] < 400


def _pool(strings):
    data, offsets = b"", []
    for s in strings:
        offsets.append(len(data))
        data += bytes([0x80 | len(s) >> 8, len(s) & 255]) * 2 + s.encode() + b"\0"
    data += b"\0" * (-len(data) % 4)
    start = 28 + 4 * len(strings)
    head = struct.pack("<HHIIIIII", 1, 28, start + len(data), len(strings), 0, 256, start, 0)
    return head + struct.pack(f"<{len(offsets)}I", *offsets) + data


def _resource_table(entries):
    """``entries``: (kind, name, value), all in the default configuration."""
    values = [value for _, _, value in entries]
    kinds = list(dict.fromkeys(kind for kind, _, _ in entries))
    types = b""
    for number, kind in enumerate(kinds, 1):
        rows = [(i, n) for i, (k, n, _) in enumerate(entries) if k == kind]
        body = b"".join(struct.pack("<HHIHBBI", 8, 0, i, 8, 0, 3, i) for i, _ in rows)
        head = 20 + 56 + 4 * len(rows)
        types += struct.pack("<HHIBBHII", 0x201, 76, head + len(body), number, 0, 0, len(rows), head)
        types += struct.pack("<I", 56) + b"\0" * 52
        types += struct.pack(f"<{len(rows)}I", *range(0, 16 * len(rows), 16)) + body
    kind_pool, key_pool = _pool(kinds), _pool([name for _, name, _ in entries])
    size = 288 + len(kind_pool) + len(key_pool) + len(types)
    package = struct.pack("<HHII", 0x200, 288, size, 0x7F) + b"\0" * 256
    package += struct.pack("<IIIII", 288, 0, 288 + len(kind_pool), 0, 0) + kind_pool + key_pool + types
    pool = _pool(values)
    return struct.pack("<HHII", 2, 12, 12 + len(pool) + len(package), 1) + pool + package


@native
def test_the_resource_table_decides_what_is_a_layout(tmp_path):
    def layout(text):
        return _binary_xml(1, text)

    table = _resource_table([
        ("string", "app_name", "YONO SBI"), ("layout", "root", "a.xml"), ("layout", "bare", "r/b"),
        ("layout", "shared", "r/c.xml"), ("drawable", "shared", "r/c.xml"), ("layout", "login", "r/d.xml"),
    ])
    decoy = "<resources><string name='x'>Harmless</string></resources>"
    apk = _apk_with(tmp_path / "a.apk", {
        "resources.arsc": table, "res/values/strings.xml": decoy, "res/values-v1/strings.xml": decoy,
        "a.xml": layout(b"at the root"), "r/b": layout(b"no extension"), "r/c.xml": layout(b"two kinds"),
        "res/layout/login.xml": layout(b"decoy"), "r/d.xml": layout(b"Enter MPIN"),
    })
    native_static.decode(apk, tmp_path / "a")
    strings = (tmp_path / "a/res/values/strings.xml").read_text()
    assert "YONO SBI" in strings and "Harmless" not in strings
    shown = " ".join(p.read_text() for p in (tmp_path / "a/res/layout").glob("*.xml"))
    assert all(t in shown for t in ("at the root", "no extension", "two kinds", "decoy", "Enter MPIN"))


def _screens(folder):
    return " ".join(p.read_text() for p in (folder / "res/layout").glob("*.xml"))


@native
def test_no_stored_name_hides_a_layout(tmp_path):
    places = ["res/dex/a.dex", "res/layout/b.png", "res/layout/c", "res/layout/d.bin", "e", "res/layout/con.xml",
              "res/layout/" + "f" * 300 + ".xml", "res/layout/g?.xml", "x/" * 200 + "h.xml"]
    names = ["x/login", "con", "a\\b", "login?", "n" * 200, "login", "Login", "LOGIN", "../../up"]
    table = _resource_table([("layout", n, p) for n, p in zip(names, places, strict=True)])
    files = {p: _binary_xml(1, b"screen %d." % i) for i, p in enumerate(places)}
    # Nothing in the table points at these, so they must not replace what is.
    files |= {"res/layout-v1/login.xml": _binary_xml(1, b"decoy"), "res/layout/login.xml.5.xml": _binary_xml(1, b"odd")}
    native_static.decode(_apk_with(tmp_path / "a.apk", {"resources.arsc": table, **files}), tmp_path / "a")
    shown = _screens(tmp_path / "a")
    assert [i for i in range(len(places)) if f"screen {i}." not in shown] == []
    assert "odd" in shown
    assert {p.name for p in tmp_path.iterdir()} == {"a", "a.apk"}


def _element(pool, tag, attributes=(), closed=True):
    """``attributes``: (namespace, name, value), all in ``pool``; no namespace is None."""
    at = pool.index
    rows = b"".join(
        struct.pack("<iiiHBBI", -1 if ns is None else at(ns), at(name), 0, 8, 0, 3, at(value))
        for ns, name, value in attributes
    )
    start = struct.pack("<HHIIiiiHHHHHH", 0x102, 16, 36 + len(rows), 1, -1, -1, at(tag), 20, 20, len(attributes), 0, 0, 0)
    return start + rows + (_end(pool, tag) if closed else b"")


def _end(pool, tag):
    return struct.pack("<HHIIiii", 0x103, 16, 24, 1, -1, -1, pool.index(tag))


def _document(*parts):
    body = b"".join(parts)
    return struct.pack("<HHI", 3, 8, 8 + len(body)) + body


ANDROID, APP = "http://schemas.android.com/apk/res/android", "http://schemas.android.com/apk/res-auto"


@native
def test_a_layout_is_known_by_what_is_inside(tmp_path):
    words = ["TextView", ANDROID, APP, "layout_width", "text", "1", "Enter MPIN", "other"]
    screen = _document(_pool(words), _element(words, "TextView", [
        (ANDROID, "layout_width", "1"), (APP, "text", "other"), (ANDROID, "text", "Enter MPIN")]))
    table = _resource_table([("aa", "login", "r/a.xml"), ("bb", "label", "State Bank"), ("raw", "x", "r/b")])
    apk = _apk_with(tmp_path / "a.apk", {"resources.arsc": table, "r/a.xml": screen, "r/b": screen, "assets/c": screen})
    native_static.decode(apk, tmp_path / "a")
    assert _screens(tmp_path / "a").count('android:text="Enter MPIN"') == 3
    assert "State Bank" in (tmp_path / "a/res/values/strings.xml").read_text()


def _with_manifest(path, manifest, files=()):
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("AndroidManifest.xml", manifest)
        for name, data in dict(files).items():
            z.writestr(name, data)
    return path


@native
def test_the_manifest_is_read_the_way_android_reads_it(tmp_path):
    words = ["manifest", "application", "package", "com.a.b", ANDROID, APP, "label", "Fake", "YONO SBI", "versionName",
             "9.9", "1.0", "late"]
    table = _pool(words)
    late = [w.replace("YONO SBI", "Calculator") for w in words]
    manifest = _document(
        _pool(late), table,
        _element(words, "manifest", [(APP, "versionName", "9.9"), (ANDROID, "versionName", "1.0"),
                                     (None, "package", "com.a.b"), (ANDROID, "package", "Fake")], closed=False),
        _element(words, "application", [(APP, "label", "Fake"), (ANDROID, "label", "YONO SBI")], closed=False),
        _pool(late), _element(words, "application", [(ANDROID, "label", "Fake")]), _end(words, "application"),
        _element(words, "application", [(ANDROID, "label", "Fake")]), _end(words, "manifest"),
    )
    facts = native_static.read_manifest(_with_manifest(tmp_path / "a.apk", manifest))
    assert (facts.app_label, facts.version_name, facts.package_name) == ("YONO SBI", "1.0", "com.a.b")


@native
def test_many_string_pools_share_one_limit(tmp_path):
    words = ["manifest", "package", "com.a.b", "x" * 100]
    start = _element(words, "manifest", [(None, "package", "com.a.b")])
    many = struct.pack("<HHIIIIII", 1, 28, 28 + 4 * 90_000 + 104, 90_000, 0, 256, 28 + 4 * 90_000, 0)
    many += b"\0" * 4 * 90_000 + b"dd" + b"x" * 100 + b"\0\0"
    apk = _with_manifest(tmp_path / "a.apk", _document(*[many] * 40, _pool(words), start))
    with pytest.raises(native_static.NativeError, match="string pool too large"):
        native_static.decode(apk, tmp_path / "a")


@native
def test_a_file_named_like_a_folder_stops_nothing(tmp_path):
    files = {"assets/www": "<p>a", "assets/www/a.js": "'YONO SBI'", "assets/www/a.js/b.js": "'Login'", "assets/www/A.JS": "'MPIN'"}
    native_static.decode(_apk_with(tmp_path / "a.apk", files), tmp_path / "a")
    text = " ".join(p.read_text() for p in (tmp_path / "a/assets").rglob("*") if p.is_file())
    assert all(word in text for word in ("YONO SBI", "Login", "MPIN"))


@native
def test_a_refused_app_still_says_who_it_is(tmp_path):
    apk = _apk_with(tmp_path / "a.apk", {"classes.dex": b"dex\n"})
    with patch.object(native_static, "scan", side_effect=native_static.LimitError("DEX size limit")):
        result = apk_analyzer.analyze_apk(str(apk))
    assert result.error == "DEX size limit" and result.flags.limited_static_visibility
    assert result.package_name == native_static.read_manifest(apk).package_name != "Unknown"


@native
def test_strings_sharing_their_bytes_still_use_memory(tmp_path):
    count = 400_000
    data = struct.pack("<H", 41) + b"\0\xd8" * 41 + b"\0\0"
    start = 28 + 4 * count
    pool = struct.pack("<HHIIIIII", 1, 28, start + len(data), count, 0, 0, start, 0) + b"\0" * 4 * count + data
    bomb = struct.pack("<HHI", 3, 8, 8 + len(pool)) + pool
    apk = _apk_with(tmp_path / "a.apk", {"res/xml/a.xml": bomb})
    assert native_static.decode(apk, tmp_path / "a")["unreadable_files"] == 1


@native
def test_a_few_huge_files_do_not_hide_the_others(tmp_path):
    files = {f"assets/{i}.html": b" " * 120_000_000 for i in range(3)}
    files |= {f"res/xml/{i}.xml": _binary_xml(500, b"x" * 30_000) for i in range(20)}
    apk = _apk_with(tmp_path / "a.apk", {**files, "res/layout/z.xml": _binary_xml(3, b"Enter MPIN")})
    facts = native_static.decode(apk, tmp_path / "a")
    assert facts["unreadable_files"] == 22
    assert "Enter MPIN" in _screens(tmp_path / "a")


def _nested(depth, text):
    words = ["TextView", ANDROID, "layout_width", "text", "1", "FrameLayout", text]
    screen = _element(words, "TextView", [(ANDROID, "layout_width", "1"), (ANDROID, "text", text)])
    return _document(_pool(words), _element(words, "FrameLayout", closed=False) * depth, screen, _end(words, "FrameLayout") * depth)


@native
def test_one_unreadable_file_does_not_hide_the_others(tmp_path):
    screen = _nested(250, "Enter MPIN")
    apk = _apk_with(tmp_path / "a.apk", {
        "res/layout/login.xml": screen, "res/layout/deep.xml": _nested(400, "decoy"),
        "res/layout/cut.xml": screen[:-30], "res/xml/cut.xml": screen[:60],
        "assets/index.html": "<h1>YONO SBI</h1>", "assets/bad.html": "BAD PAGE " * 50, "res/raw/bad.txt": "BAD TEXT " * 50,
    })
    data = bytearray(apk.read_bytes())
    with zipfile.ZipFile(apk) as z:
        for name in ("assets/bad.html", "res/raw/bad.txt"):
            info = z.getinfo(name)
            at = info.header_offset + 30 + len(name)
            data[at:at + info.compress_size] = b"\xff" * info.compress_size
    apk.write_bytes(data)
    result = ApktoolEngine().analyze(str(apk))
    assert result.available and result.apktool_version == "sudarshan-static"
    assert result.error.startswith("5 file(s)")
    assert {"Enter MPIN", "YONO SBI"} <= set(result.ui_profile["strings"])


@pytest.mark.parametrize("msg", [
    "ZIP entry count limit",
    "archive expansion limit",
    "DEX table too large",
    "APK too large",
    "string pool too large",
    "string count exceeded",
    "resource count exceeded",
    "too many resource configs",
    "too much XML junk",
    "decode limit",
    "XML expansion limit",
    "DEX fact limit",
    "instruction limit",
])
def test_limit_messages_raise_limit_error(monkeypatch, msg):
    monkeypatch.setenv("SUDARSHAN_STATIC_BIN", "override")
    payload = json.dumps({"error": msg}).encode("utf-8")
    monkeypatch.setattr(
        subprocess, "run",
        lambda *_a, **_kw: Mock(returncode=1, stdout=payload, stderr=b""),
    )
    with pytest.raises(native_static.LimitError, match=msg):
        native_static.read_manifest("bomb.apk")


def test_timeout_raises_limit_error(monkeypatch):
    monkeypatch.setenv("SUDARSHAN_STATIC_BIN", "override")

    def timeout(args, **_kwargs):
        raise subprocess.TimeoutExpired(args, 30)

    monkeypatch.setattr(subprocess, "run", timeout)
    with pytest.raises(native_static.LimitError, match="timed out"):
        native_static.read_manifest("slow.apk")


@pytest.mark.parametrize("msg", [
    "missing manifest",
    "bad DEX header",
    "bad compressed stream for res/limit.xml",
])
def test_non_limit_errors_do_not_raise_limit_error(monkeypatch, msg):
    monkeypatch.setenv("SUDARSHAN_STATIC_BIN", "override")
    payload = json.dumps({"error": msg}).encode("utf-8")
    monkeypatch.setattr(
        subprocess, "run",
        lambda *_a, **_kw: Mock(returncode=1, stdout=payload, stderr=b""),
    )
    with pytest.raises(native_static.NativeError) as exc_info:
        native_static.read_manifest("broken.apk")
    assert not isinstance(exc_info.value, native_static.LimitError)


def test_decode_removes_partial_output_on_failure_but_keeps_preexisting_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("SUDARSHAN_STATIC_BIN", "override")
    dest = tmp_path / "partial"

    def fail_after_writing(args, **_kwargs):
        out_dir = Path(args[3])
        out_dir.mkdir()
        (out_dir / "AndroidManifest.xml").write_text("<manifest/>")
        return Mock(returncode=1, stdout=b'{"error":"bad compressed stream for a"}', stderr=b"")

    monkeypatch.setattr(subprocess, "run", fail_after_writing)
    with pytest.raises(native_static.NativeError):
        native_static.decode("broken.apk", dest)
    assert not dest.exists()

    existing = tmp_path / "existing"
    existing.mkdir()
    sentinel = existing / "keep.txt"
    sentinel.write_text("keep")
    monkeypatch.setattr(
        subprocess, "run",
        lambda *_a, **_kw: Mock(returncode=1, stdout=b'{"error":"decode directory must be new"}', stderr=b""),
    )
    with pytest.raises(native_static.NativeError):
        native_static.decode("broken.apk", existing)
    assert sentinel.is_file()


def test_apktool_engine_skips_java_fallback_on_limit_error(tmp_path, monkeypatch):
    from sudarshan_core.engines.apktool_engine import ApktoolEngine

    apk = tmp_path / "bomb.apk"
    apk.touch()
    engine = ApktoolEngine()
    monkeypatch.setattr(
        native_static, "decode",
        Mock(side_effect=native_static.LimitError("decode exited 1 decode limit")),
    )
    java_run = Mock(side_effect=AssertionError("Java apktool must not run on LimitError"))
    monkeypatch.setattr(engine, "_java_available", lambda: True)
    monkeypatch.setattr(engine, "_run_and_analyze", java_run)

    result = engine.analyze(str(apk))
    java_run.assert_not_called()
    assert result.available is False
    assert "decode limit" in (result.error or "")


def test_analyze_apk_skips_androguard_on_limit_error(tmp_path, monkeypatch):
    apk = tmp_path / "bomb.apk"
    apk.write_bytes(b"PK\x03\x04")
    monkeypatch.setattr(
        native_static, "scan",
        Mock(side_effect=native_static.LimitError("scan exited 1 archive expansion limit")),
    )
    fallback = Mock(side_effect=AssertionError("Androguard must not run on LimitError"))
    monkeypatch.setattr(apk_analyzer, "_androguard_analysis", fallback)

    result = apk_analyzer.analyze_apk(str(apk))
    fallback.assert_not_called()
    assert result.engine == "rust_limited"
    assert "archive expansion limit" in getattr(result, "error", "")
    assert result.flags.limited_static_visibility is True
    assert result.flags.has_concealed_payload is True
    assert any("archive expansion limit" in line for line in result.flags.concealment_evidence)
