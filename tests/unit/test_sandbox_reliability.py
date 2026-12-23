"""Faults that made one sandbox run break, or colour the result of, the next."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from sudarshan_core.analyzers.native_static import NativeError
from sudarshan_core.engines import frida_sandbox
from sudarshan_core.engines.agentic.tool_executor import ToolExecutor
from sudarshan_core.sandbox import FridaUnavailable
from sudarshan_core.sandbox.android_studio import AndroidStudioProvider
from sudarshan_core.sandbox.config import load_sandbox_config
from sudarshan_core.sandbox.device_channel import FOCUS_COMMAND


# ─── Keyboard and focus probes ───────────────────────────────────────────────

@pytest.mark.parametrize("dump,visible", [
    ("mInputShown=true", True),
    ("mInputShown=false", False),
    # The keyboard service still says "shown" long after it is gone. Believing
    # it sent BACK, which closed the form instead.
    ("mInputShown=false\n  mIsInputViewShown=true mStatusIcon=0", False),
    ("mIsInputViewShown=true", True),
    ("mIsInputViewShown=false", False),
    ("", None),
])
async def test_only_a_keyboard_on_screen_counts_as_visible(dump, visible):
    executor = ToolExecutor(device_serial="fixture-5554", package_name="com.example")
    executor._adb = AsyncMock(return_value=(True, dump))
    assert await executor.is_keyboard_visible() is visible


def test_the_foreground_is_not_read_from_the_last_anr_report():
    """Plain `dumpsys window` opens with a frozen copy of the last app that hung."""
    assert "dumpsys window displays" in FOCUS_COMMAND
    assert "dumpsys window |" not in FOCUS_COMMAND


# ─── Leaving the device clean ────────────────────────────────────────────────

def _device(monkeypatch, packages, qemu="1"):
    installed, removed = set(packages), []

    def adb(*args, **_kwargs):
        line = " ".join(args)
        if "getprop" in line:
            return True, f"{qemu}\n"
        if "list packages -3" in line:
            return True, "\n".join(f"package:{p}" for p in sorted(installed))
        if args[2] == "uninstall":
            installed.discard(args[3])
            removed.append(args[3])
            return True, "Success"
        raise AssertionError(line)

    monkeypatch.setattr(frida_sandbox, "_adb", adb)
    monkeypatch.delenv("SUDARSHAN_KEEP_SAMPLE", raising=False)
    return removed


def test_the_sample_and_its_payload_are_removed_and_nothing_else(monkeypatch):
    removed = _device(monkeypatch, {
        "com.sample", "com.dropped", "com.analyst.tool", "com.github.uiautomator",
    })
    frida_sandbox._remove_sample("emulator-5554", {"com.analyst.tool"}, "com.sample")
    assert removed == ["com.dropped", "com.sample"]


def test_a_sample_left_by_an_earlier_run_is_still_removed(monkeypatch):
    removed = _device(monkeypatch, {"com.sample"})
    frida_sandbox._remove_sample("emulator-5554", {"com.sample"}, "com.sample")
    assert removed == ["com.sample"]


def test_nothing_is_uninstalled_from_a_physical_phone(monkeypatch):
    removed = _device(monkeypatch, {"com.mybank"}, qemu="")
    frida_sandbox._remove_sample("R58M12345", set(), "com.mybank")
    assert removed == []


def test_nothing_is_uninstalled_when_the_starting_state_is_unknown(monkeypatch):
    removed = _device(monkeypatch, {"com.sample", "com.analyst.tool"})
    frida_sandbox._remove_sample("emulator-5554", None, "com.sample")
    assert removed == []


# ─── Installing the Frida server ─────────────────────────────────────────────

@pytest.fixture
def provider(monkeypatch, tmp_path):
    monkeypatch.setenv("SANDBOX_PROVIDER", "android_avd")
    binary = tmp_path / "frida-server"
    binary.write_bytes(b"x" * 100)
    p = AndroidStudioProvider(load_sandbox_config())
    monkeypatch.setattr(p, "resolve_frida_binary", lambda *a, **k: SimpleNamespace(
        found=True, path=binary, abi="x86_64", expected_name="frida-server"))
    return p


def test_an_interrupted_push_never_reaches_the_final_path(provider, monkeypatch):
    shell = []
    monkeypatch.setattr(provider, "adb", lambda *a, **k: (False, "device offline"))
    monkeypatch.setattr(provider, "adb_shell", lambda s, c, **k: shell.append(c) or (True, ""))
    with pytest.raises(FridaUnavailable):
        provider.push_frida_server("emulator-5554")
    assert shell == []


def test_a_finished_push_is_renamed_into_place(provider, monkeypatch):
    pushed, shell = [], []
    monkeypatch.setattr(provider, "adb", lambda *a, **k: pushed.append(a[-1]) or (True, "1 file pushed"))
    monkeypatch.setattr(provider, "adb_shell", lambda s, c, **k: shell.append(c) or (True, ""))
    remote = provider.push_frida_server("emulator-5554")
    assert pushed == [f"{remote}.part"]
    assert shell[0].startswith(f"mv -f {remote}.part {remote}")


@pytest.mark.parametrize("size,truncated", [("60", True), ("100", False), ("", False)])
def test_a_half_copied_server_is_recognised(provider, monkeypatch, size, truncated):
    monkeypatch.setattr(provider, "adb_shell", lambda *a, **k: (True, size))
    assert provider._remote_binary_is_truncated("emulator-5554", "/data/local/tmp/f") is truncated


# ─── Reading the package name ────────────────────────────────────────────────

def test_the_manifest_is_still_read_when_the_native_reader_fails(monkeypatch):
    def broken(_path):
        raise NativeError("no binary")

    class FakeApk:
        def __init__(self, _path): pass
        def get_activities(self): return ["com.example.Main"]
        def get_intent_filters(self, _kind, _name): return {"data": [{"scheme": "upi"}]}
        def get_package(self): return "com.example"
        def get_main_activity(self): return "com.example.Main"
        def get_permissions(self): return ["android.permission.INTERNET"]

    monkeypatch.setattr(frida_sandbox, "read_manifest", broken)
    monkeypatch.setattr("androguard.core.apk.APK", FakeApk)
    manifest = frida_sandbox._read_manifest("x.apk")
    assert (manifest.package_name, manifest.main_activity) == ("com.example", "com.example.Main")
    assert manifest.uri_schemes == ["upi"]
