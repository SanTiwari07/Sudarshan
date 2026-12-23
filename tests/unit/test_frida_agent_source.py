"""The Frida agent must observe an app without breaking or misreporting it."""

import re
from collections import Counter
from pathlib import Path

import pytest

HOOKS = (Path(__file__).resolve().parents[2]
         / "shared/sudarshan_core/engines/frida_hooks")
SOURCE = (HOOKS / "banking_trojan.js").read_text(encoding="utf-8")


def _local_url(url: str) -> bool:
    pattern = re.search(r"var LOCAL_URL = /(.+)/i;", SOURCE).group(1)
    return re.search(pattern.replace(r"\/", "/"), url, re.I) is not None


def test_no_hook_is_registered_twice():
    """A method has one implementation: a second hook silently removes the first."""
    names = Counter(re.findall(r"registerHook\('([^']+)'\)", SOURCE))
    assert [n for n, count in names.items() if count > 1] == []


def test_system_loadlibrary_itself_is_not_replaced():
    """It resolves the library through its CALLER's class loader, so replacing
    it made every app crash at launch on Android 14."""
    assert not re.search(r"System\.loadLibrary\.(overload\([^)]*\)\.)?implementation", SOURCE)


@pytest.mark.parametrize("url", [
    "https://localhost/", "http://127.0.0.1:8080/x", "file:///android_asset/a.html",
    "jar:file:/system/framework/framework.jar!/x", "data:text/html,hi",
])
def test_an_apps_own_page_is_not_network_traffic(url):
    assert _local_url(url)


@pytest.mark.parametrize("url", [
    "https://evil.example/c2", "http://10.0.0.5/", "https://localhost.evil.example/",
    "https://127.0.0.1.evil.example/", "http://evil.example/?u=https://localhost/",
])
def test_a_remote_host_cannot_pass_as_local(url):
    assert not _local_url(url)


def test_the_bundle_is_built_from_this_source():
    bundle = (HOOKS / "banking_trojan.bundle.js").read_text(encoding="utf-8")
    for marker in ("app_crash_teardown", "sdsnDraining", "LOCAL_URL"):
        assert marker in SOURCE and marker in bundle


@pytest.mark.parametrize("category", ["network", "app_telemetry"])
def test_a_page_the_app_ships_itself_still_reaches_the_lookalike_check(category):
    """Local pages are not scored as traffic, but they are what phishing kits show."""
    from sudarshan_core.engines.vide.pipeline import (
        collect_overlay_payloads, collect_webview_html_from_frida_events,
    )

    html = "<html><title>State Bank of India</title><input type=password></html>"
    run = {"frida_events": {category: [
        {"data": {"hook": "WebView.loadDataWithBaseURL", "html_preview": html}},
    ]}}
    assert collect_webview_html_from_frida_events(run) == [html]
    assert [p["html"] for p in collect_overlay_payloads(run)] == [html]
