"""Bounded subprocess interface to sudarshan-static. Failures raise NativeError."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import threading
from collections import OrderedDict
from concurrent.futures import Future
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

PathLike = str | os.PathLike[str]

INDIAN_BANK_PACKAGES = [
    "com.boi", "com.sbi", "com.icici", "com.hdfc", "com.axis",
    "com.pnb", "com.kotak", "com.canara", "com.unionbank", "com.bankofindia",
    "com.aubank", "com.idfcfirstbank", "com.rblbank", "com.yesbank",
    "com.indusind", "com.federalbank", "com.southindianbank", "com.karnataka",
    "com.npci", "com.bhimupi", "in.org.npci.upiapp",
]

# The permission and class stages scan the same APK at the same time. The first
# one runs the scanner and the other waits for that result.
_SCAN_CACHE_SIZE = 8
_scans: OrderedDict[tuple, Future] = OrderedDict()
_scans_lock = threading.Lock()


class NativeError(RuntimeError):
    pass


class LimitError(NativeError):
    """Raised when sudarshan-static refuses an APK due to a resource or time bound."""


# Every resource-limit message in rust-engine/src uses one of these phrases.
_LIMIT_MARKERS = ("limit", "exceeded", "too large", "too many", "too much")


def _error_message(raw: bytes) -> str:
    try:
        data = json.loads(raw)
        if isinstance(data, dict) and isinstance(data.get("error"), str):
            return data["error"]
    except ValueError:
        pass
    return raw[:512].decode("utf-8", "replace")


def _is_limit_error(message: str) -> bool:
    lower = message.lower()
    # Entry names are attacker-controlled and appear in bad compressed stream errors.
    if lower.startswith("bad compressed stream for "):
        return False
    return any(marker in lower for marker in _LIMIT_MARKERS)


@dataclass
class Service:
    name: str
    permission: str = ""
    actions: list[str] = field(default_factory=list)
    exported: bool | None = None


@dataclass
class Manifest:
    package_name: str
    main_activity: str
    activities: list[str]
    services: list[Service]
    receivers: list[str]
    providers: list[str]
    permissions: list[str]
    uri_schemes: list[str]
    app_label: str
    version_name: str | None
    min_sdk: str | None
    target_sdk: str | None
    certificate: dict[str, Any] | None


def find_binary() -> str | None:
    override = os.getenv("SUDARSHAN_STATIC_BIN")
    if override:
        return override
    name = "sudarshan-static" + (".exe" if os.name == "nt" else "")
    installed = shutil.which(name)
    if installed:
        return installed
    local = Path(__file__).resolve().parents[3] / "rust-engine" / "target" / "release" / name
    return str(local) if local.is_file() else None


def _run(command: str, apk_path: PathLike, *options: str) -> bytes:
    binary = find_binary()
    if not binary:
        raise NativeError("sudarshan-static not found")
    args = [binary, command, os.fspath(apk_path), *options]
    try:
        proc = subprocess.run(args, capture_output=True, timeout=30)
    except subprocess.TimeoutExpired as exc:
        raise LimitError(str(exc)) from exc
    except (OSError, subprocess.SubprocessError) as exc:
        raise NativeError(str(exc)) from exc
    if proc.returncode:
        raw = proc.stdout or proc.stderr
        detail = raw[:512].decode("utf-8", "replace")
        cls = LimitError if _is_limit_error(_error_message(raw)) else NativeError
        raise cls(f"{command} exited {proc.returncode} {detail}")
    return proc.stdout


def _parse(output: bytes) -> dict[str, Any]:
    try:
        result = json.loads(output)
    except ValueError as exc:
        raise NativeError(str(exc)) from exc
    if not isinstance(result, dict) or not result.get("package_name"):
        raise NativeError("missing package in native output")
    return result


def _scan_key(apk_path: PathLike) -> tuple:
    try:
        stat = os.stat(apk_path)
    except OSError as exc:
        raise NativeError(str(exc)) from exc
    # Size and mtime alone miss a same-sized file copied over with its old date.
    return (
        find_binary(), os.path.abspath(apk_path),
        stat.st_mtime_ns, stat.st_size, stat.st_ctime_ns, stat.st_ino,
    )


def scan(apk_path: PathLike) -> dict[str, Any]:
    """Return scan JSON. Repeated scans of an unchanged file share one run."""
    key = _scan_key(apk_path)
    with _scans_lock:
        pending = _scans.get(key)
        owner = pending is None
        if owner:
            pending = _scans[key] = Future()
            while len(_scans) > _SCAN_CACHE_SIZE:
                _scans.popitem(last=False)
        else:
            _scans.move_to_end(key)
    if owner:
        try:
            options = [arg for p in INDIAN_BANK_PACKAGES for arg in ("--package", p)]
            output = _run("scan", apk_path, *options)
            result = _parse(output)
            if _scan_key(apk_path) != key:
                raise NativeError("APK changed during the scan")
            pending.set_result(output)
            return result
        except BaseException as exc:
            # A timeout or a missing binary may not repeat, so do not keep it.
            with _scans_lock:
                if _scans.get(key) is pending:
                    del _scans[key]
            # Ctrl-C belongs to this thread, not to the ones waiting for it.
            pending.set_exception(
                exc if isinstance(exc, Exception) else NativeError("scan interrupted")
            )
            raise
    # Parsed per caller, so nobody can modify another stage's copy.
    return _parse(pending.result())


def decode(apk_path: PathLike, decode_dir: PathLike) -> dict[str, Any]:
    """
    Decode the app into decode_dir, which must be new.

    Only files that VIDE opens are written. What the other resources say is in
    the returned facts: see rust-engine/vide/src/resources.rs.
    """
    dest = Path(decode_dir)
    existed = dest.exists() or dest.is_symlink()
    try:
        return _parse(_run("decode", apk_path, os.fspath(dest))).get("resources") or {}
    except BaseException:
        # Remove partially written files created by this call without touching a preexisting dir.
        if not existed:
            shutil.rmtree(dest, ignore_errors=True)
        raise


def read_manifest(apk_path: PathLike) -> Manifest:
    """Read the manifest and signer metadata without decoding bytecode."""
    data = _parse(_run("manifest", apk_path))
    try:
        fields = {key: data[key] for key in Manifest.__dataclass_fields__}
        fields["services"] = [Service(**s) for s in fields["services"]]
        return Manifest(**fields)
    except (KeyError, TypeError) as exc:
        raise NativeError(f"invalid manifest output {exc}") from exc

