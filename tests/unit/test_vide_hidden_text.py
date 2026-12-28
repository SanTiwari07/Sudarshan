"""A clone's text is found however the app writes it down."""

from __future__ import annotations

import pytest

from sudarshan_core.engines.vide import js_bundle
from sudarshan_core.engines.vide.html_profile import profile_from_html
from sudarshan_core.engines.vide.layout_extractor import (
    extract_html_strings,
    extract_web_bundle,
)


@pytest.fixture(params=["native", "python"])
def ui_strings(request, monkeypatch):
    if request.param == "python":
        for name in ("_rust_ui_strings", "_rust_tags", "_rust_plain"):
            monkeypatch.setattr(js_bundle, name, None)
    elif js_bundle._rust_ui_strings is None:
        pytest.skip("native library not built")
    return js_bundle.extract_ui_strings


@pytest.mark.parametrize(
    "script",
    [
        r'x="\u{0000053}BI Login"',
        r'x="S\u{db40}\u{dd00}BI Login"',
        r'x="S\0BI Login"',
        'x="S\u070fBI Login"',
        '/*"`\'*/x="SBI Login"',
        '// it\'s "\nx="SBI Login"',
        'r=/["\'`]/;x="SBI Login"',
        'x=`a${b("SBI Login")}c`',
        'x="SBI \\\r\nLogin"',
        '/*"`\'*/x="SBI \\\r\nLogin"',
    ],
)
def test_label_in_a_script(ui_strings, script):
    assert "SBI Login" in ui_strings(script)


@pytest.mark.parametrize("html", [
    "<p>YO<!-- -->NO SBI</p>",
    "<p><span>YO</span>NO SBI</p>",
    "<p><cite>YO</cite><x-y>NO</x-y> SBI</p>",
    '<p><span title=">">YO</span>NO SBI</p>',
    "<p><span title='<'>YO</span>NO SBI</p>",
    '<div title=">">YONO SBI</div>',
    '<p a==">YONO SBI</p><p b=">',
    '<p a=b=">YONO SBI</p><p b=">',
    '<p ">YONO SBI</p><p ">',
    '<meta content="<script>"><h1>YONO SBI</h1>',
    '<meta content="<!--"><h1>YONO SBI</h1>',
    '<style><p title="</style><h1>YONO SBI</h1><p class="">',
    "<img alt=x><b>YONO SBI</b><img alt=y>",
    "<p>YO</>NO SBI</p>",
    "<p>YO</ x>NO SBI</p>",
    "<p>YO<?php x ?>NO SBI</p>",
    "<p>YO<!x>NO SBI</p>",
    "<p>YO<script>1</script>NO SBI</p>",
    "<p>YO<style>a{}</style>NO SBI</p>",
    "<p \x0b><h1>YONO SBI</h1>",
    "<p \xa0><h1>YONO SBI</h1>",
    "<svg><style><h1>YONO SBI</h1>",
    "<svg><script><h1>YONO SBI</h1></script>",
    "<svg></svg><math><style><svg><style><h1>YONO SBI</h1></style>",
])
def test_label_split_by_markup_that_does_not_show(html):
    page = f"<html><body>{html}</body></html>"
    assert "YONO SBI" in extract_html_strings(js_bundle.split_scripts(page)[0])
    assert "YONO SBI" in profile_from_html(page).strings


def test_runtime_page_gives_attributes_and_script_text():
    page = (
        '<html><input placeholder="Enter MPIN" value="Login with OTP"><img alt="YONO SBI">'
        r'<script>t.textContent="\x53tate Bank of India"</script></html>'
    )
    assert {"Enter MPIN", "Login with OTP", "YONO SBI", "State Bank of India"} <= set(
        profile_from_html(page).strings
    )


def test_script_tag_in_a_comment_does_not_hide_the_page(tmp_path):
    (tmp_path / "assets").mkdir()
    page = "<!-- <script> -->" + " " * 51_000 + "<h1>YONO SBI</h1>"
    (tmp_path / "assets/index.html").write_text(page, encoding="utf-8")
    assert "YONO SBI" in extract_web_bundle(tmp_path).strings


@pytest.mark.parametrize("name", ["capacitor.js", "cordova.js", "native-bridge.js"])
def test_script_named_after_a_framework_is_still_read(tmp_path, name):
    (tmp_path / "assets").mkdir()
    (tmp_path / "assets" / name).write_text('x="YONO SBI"', encoding="utf-8")
    assert extract_web_bundle(tmp_path).strings == ["YONO SBI"]


def test_many_tiny_files_do_not_push_out_the_real_one(tmp_path):
    (tmp_path / "assets").mkdir()
    for i in range(16_001):
        (tmp_path / f"assets/{i}.js").write_bytes(b"1")
    (tmp_path / "assets/app.js").write_text('x="YONO SBI";' + " " * 100, encoding="utf-8")
    assert extract_web_bundle(tmp_path).strings == ["YONO SBI"]


def test_colour_hidden_in_a_script_escape(tmp_path):
    (tmp_path / "assets").mkdir()
    (tmp_path / "assets/app.js").write_text(r'c="\x23005a9c"', encoding="utf-8")
    assert extract_web_bundle(tmp_path).colors == ["#005a9c"]
