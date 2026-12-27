"""Bounded subprocess interface to sudarshan-static. Failures raise NativeError."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

PathLike = str | os.PathLike[str]


class NativeError(RuntimeError):
    pass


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


def _run(command: str, apk_path: PathLike, *options: str) -> dict[str, Any]:
    binary = find_binary()
    if not binary:
        raise NativeError("sudarshan-static not found")
    args = [binary, command, os.fspath(apk_path), *options]
    try:
        proc = subprocess.run(args, capture_output=True, timeout=30)
        if proc.returncode:
            detail = (proc.stdout or proc.stderr)[:512].decode("utf-8", "replace")
            raise NativeError(f"{command} exited {proc.returncode} {detail}")
        result = json.loads(proc.stdout)
        if not isinstance(result, dict) or not result.get("package_name"):
            raise NativeError("missing package in native output")
        return result
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        raise NativeError(str(exc)) from exc


def scan(apk_path: PathLike, *, decode_dir: PathLike | None = None,
         packages: Iterable[str] = ()) -> dict[str, Any]:
    """Return scan JSON. Optional decode_dir must be a new directory.

    ``packages`` are the bank package prefixes to look for in the DEX strings.
    """
    options = [arg for package in packages for arg in ("--package", package)]
    if decode_dir is not None:
        options += ["--decode-dir", os.fspath(decode_dir)]
    return _run("scan", apk_path, *options)


def read_manifest(apk_path: PathLike) -> Manifest:
    """Read the manifest and signer metadata without decoding bytecode."""
    data = _run("manifest", apk_path)
    try:
        fields = {key: data[key] for key in Manifest.__dataclass_fields__}
        fields["services"] = [Service(**s) for s in fields["services"]]
        return Manifest(**fields)
    except (KeyError, TypeError) as exc:
        raise NativeError(f"invalid manifest output {exc}") from exc

