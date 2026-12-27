"""The Rust kernels must give the answers of the Python code they replace."""
import random
import time
from difflib import SequenceMatcher
from importlib import reload

import pytest

from sudarshan_core import native
from sudarshan_core.engines.vide import color_match, fuzzy, js_bundle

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


def test_palette_can_be_any_iterable():
    assert color_match.best_match("#1b4aa0", {"#1b4aa0"}) == ("#1b4aa0", 1.0)


def test_python_path_can_be_forced(monkeypatch):
    monkeypatch.setenv("SUDARSHAN_DISABLE_NATIVE", "1")
    try:
        assert not reload(native).available()
    finally:
        monkeypatch.undo()
        assert reload(native).available()
