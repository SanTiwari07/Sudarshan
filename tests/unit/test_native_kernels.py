"""The Rust kernels must give the answers of the Python code they replace."""
import random
from importlib import reload

import pytest

from sudarshan_core import native
from sudarshan_core.engines.vide import color_match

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


def test_python_path_can_be_forced(monkeypatch):
    monkeypatch.setenv("SUDARSHAN_DISABLE_NATIVE", "1")
    try:
        assert not reload(native).available()
    finally:
        monkeypatch.undo()
        assert reload(native).available()
