"""The Rust kernels must give the answers of the Python code they replace."""
import random
import struct
import time
from difflib import SequenceMatcher
from importlib import reload

import pytest

from sudarshan_core import native
from sudarshan_core.engines.vide import color_match, dex_strings, fuzzy, js_bundle, layout_extractor

pytestmark = pytest.mark.skipif(not native.available(), reason="build rust-engine --release first")

RNG = random.Random(2026)


def _hex():
    return "#%06x" % RNG.randrange(1 << 24)


@pytest.fixture
def python_colors(monkeypatch):
    """Switch color_match to its Python path for the rest of the test."""
    def switch():
        for name in ("_rust_distance", "_rust_is_brand", "_rust_nearest"):
            monkeypatch.setattr(color_match, name, None)
    return switch


def test_colour_distance_matches_python(python_colors):
    odd = ["", "#", "#fff", "abc", " #1b4aa0 ", "#1b4aa0ff", "#12", "##123456", "no", None, "\ud800"]
    pairs = [(_hex(), _hex()) for _ in range(5000)] + [(a, "#1b4aa0") for a in odd]
    # Near-identical shades are where the thresholds sit.
    for _ in range(2000):
        n = RNG.randrange(1 << 24)
        pairs.append(("#%06x" % n, "#%06x" % (n ^ RNG.randrange(16))))
    rust = [(color_match.color_distance(a, b), color_match.is_brand_color(a)) for a, b in pairs]
    python_colors()
    python = [(color_match.color_distance(a, b), color_match.is_brand_color(a)) for a, b in pairs]
    for (rust_d, rust_b), (python_d, python_b) in zip(rust, python):
        assert rust_d == pytest.approx(python_d, abs=1e-9)
        assert rust_b == python_b


def test_palette_similarity_matches_python(python_colors):
    cases = [([_hex() for _ in range(RNG.randrange(40))], [_hex() for _ in range(RNG.randrange(12))])
             for _ in range(200)]
    cases += [(["#EB6E1F", "junk"], ["#EB6E1F", "#eb6e20"]), (["#fff"], ["#EB6E1F"]), ([], [])]
    rust = [color_match.palette_similarity(*case) for case in cases]
    python_colors()
    for case, got in zip(cases, rust):
        want = color_match.palette_similarity(*case)
        assert got.pop("score") == pytest.approx(want.pop("score"), abs=1e-12)
        assert got == want


def test_sequence_ratio_matches_difflib():
    roles = "container text input button image list webview nav other".split()

    def text():
        kind = RNG.randrange(3)
        if kind == 0:
            return " ".join(RNG.choices(roles, k=RNG.randrange(90)))
        # From 200 characters difflib starts ignoring the popular ones.
        return "".join(RNG.choices("ab é₹\n" if kind == 1 else "abcdefgh ", k=RNG.randrange(300)))

    for _ in range(1500):
        a, b = text(), text()
        if RNG.random() < 0.3:
            b = a[:RNG.randrange(len(a) + 1)] + b[:20] + a[RNG.randrange(len(a) + 1):]
        assert fuzzy.sequence_ratio(a, b) == SequenceMatcher(None, a, b).ratio()


def test_sequence_ratio_keeps_lone_surrogates_apart():
    pairs = [("\ud800", "\ud801"), ("\ud800", "\ufffd"), ("a\ud800", "b\ud800"),
             ("a" * 100, "x" + "a" * 99 + "\ud800" * 34)]
    for a, b in pairs:
        assert fuzzy.sequence_ratio(a, b) == SequenceMatcher(None, a, b).ratio()


def test_long_tag_names_cannot_stall_the_layout_comparison():
    alphabet = "".join(map(chr, range(0x4E00, 0x4E00 + 9000)))
    started = time.perf_counter()
    fuzzy.sequence_ratio(alphabet * 30, alphabet * 30)
    assert time.perf_counter() - started < 5


def test_js_scanner_matches_python(monkeypatch):
    parts = ["`", '"', "'", "\\", "\n", "Login", "Sign In", "jsx(", "jsxs)(", "createElement (", "div", "h1",
             " ", "\x1c", "\u2003", "é", "₹", "’", "(", ")", "flex", "12px", "A_B", "https:", "x" * 30, "Pay 5%"]
    bundles = ["".join(RNG.choices(parts, k=RNG.randrange(25))) for _ in range(20000)]
    rust = [(js_bundle.extract_ui_strings(b), js_bundle.extract_jsx_tags(b)) for b in bundles]
    monkeypatch.setattr(js_bundle, "_rust_ui_strings", None)
    monkeypatch.setattr(js_bundle, "_rust_tags", None)
    assert rust == [(js_bundle.extract_ui_strings(b), js_bundle.extract_jsx_tags(b)) for b in bundles]


@pytest.mark.parametrize("rust", [True, False])
def test_a_crafted_bundle_cannot_stall_the_scan(monkeypatch, rust):
    if not rust:
        monkeypatch.setattr(js_bundle, "_rust_ui_strings", None)
        monkeypatch.setattr(js_bundle, "_rust_tags", None)
    started = time.perf_counter()
    assert js_bundle.extract_ui_strings("a=`Login`;`" + "\\`" * 200_000) == ["Login"]
    assert js_bundle.extract_jsx_tags("jsx" + " " * 200_000 + ";jsx(`div`") == ["div"]
    assert time.perf_counter() - started < 5


def _dex(strings, entries=None):
    count = entries or len(strings)
    head = bytearray(0x70)
    head[:8] = b"dex\n035\0"
    struct.pack_into("<II", head, 0x38, count, 0x70)
    offsets, data = [], bytearray()
    for text in strings:
        offsets.append(0x70 + 4 * count + len(data))
        data += bytes([len(text) & 0x7F]) + text + b"\0"
    table = b"".join(struct.pack("<I", offsets[i % len(offsets)]) for i in range(count))
    return bytes(head) + table + bytes(data)


def test_dex_labels_match_python(tmp_path, monkeypatch):
    words = ["Login", "login", "MPIN", "m-pin", "UPI", "OTP", "Account", "Balance", "User", "ID", "Net", "Banking",
             "Pay", "Bill", "bills", "Transaction", "Fragment", "failed to", "must be", "()", ".java", "java", "com/",
             "_", "/", "-", ":", "%s", "#fff", "{", "'", "5", "₹", "é", "ß", "İ", "ı", "ſ", "K", "²", "\u0301", "Ⓐ", "\x1c", "\u2003", "\n",
             "x" * 40]
    texts = ["".join(w + RNG.choice(["", " ", " "]) for w in RNG.choices(words, k=RNG.randrange(1, 6)))
             for _ in range(60000)]
    raw = [t.encode() for t in texts] + [b"\xff Login", b"Login " * 100, b""]
    files = [tmp_path / "classes.dex", tmp_path / "classes2.dex", tmp_path / "broken.dex", tmp_path / "missing.dex"]
    files[0].write_bytes(_dex(raw[:30000]))
    files[1].write_bytes(_dex(raw[30000:]))
    files[2].write_bytes(b"\x01Enter MPIN\x02ab\x03" + b"A" * 63 + b"UPI Balance\xff")
    rust = dex_strings.mine_banking_strings(files, limit=10**6)
    monkeypatch.setattr(dex_strings, "_rust_labels", None)
    assert len(rust) > 1000
    assert rust == dex_strings.mine_banking_strings(files, limit=10**6)


@pytest.mark.parametrize("rust", [True, False])
def test_a_crafted_dex_cannot_stall_the_label_search(tmp_path, monkeypatch, rust):
    if not rust:
        monkeypatch.setattr(dex_strings, "_rust_labels", None)
    path = tmp_path / "classes.dex"
    path.write_bytes(_dex([b"A" * (16 << 20)], entries=400_000))
    started = time.perf_counter()
    assert dex_strings.mine_banking_strings([path]) == []
    assert time.perf_counter() - started < 5


def test_resource_colours_match_python(tmp_path, monkeypatch):
    for i in range(60):
        folder = tmp_path / RNG.choice(["layout", "Layout-v2", "drawable", "values", "values-é"])
        folder.mkdir(exist_ok=True)
        body = " ".join(f"#{RNG.randrange(16 ** 8):0{RNG.randrange(5, 10)}X}" for _ in range(20))
        (folder / f"{RNG.choice('aBcD')}{i}.xml").write_bytes(b"\xff" + body.encode())
    rust = layout_extractor._resource_colors(tmp_path)
    monkeypatch.setattr(layout_extractor, "_rust_colors", None)
    assert rust and rust == layout_extractor._resource_colors(tmp_path)


def test_palette_can_be_any_iterable():
    assert color_match.best_match("#1b4aa0", {"#1b4aa0"}) == ("#1b4aa0", 1.0)


def test_python_path_can_be_forced(monkeypatch):
    monkeypatch.setenv("SUDARSHAN_DISABLE_NATIVE", "1")
    try:
        assert not reload(native).available()
    finally:
        monkeypatch.undo()
        assert reload(native).available()
