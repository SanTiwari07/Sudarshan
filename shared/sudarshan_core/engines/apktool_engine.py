"""Native APK resource and VIDE analysis with a Java APKTool fallback."""
from __future__ import annotations

import logging
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from sudarshan_core.analyzers import native_static
from sudarshan_core.engines.vide.layout_extractor import resource_colors

logger = logging.getLogger(__name__)

APKTOOL_PATH: str = os.getenv("APKTOOL_PATH", "apktool")

# Suspicious content in resource files. The first that matches a file is reported.
_SUSPICIOUS_RESOURCE_PATTERNS = [
    re.compile(rule, re.IGNORECASE | re.ASCII)
    for rule in (
        r"https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}",
        r"https?://(?:[a-z0-9\-]+\.)+(?:top|xyz|ru|tk|pw|cc)\b",
        r"accessibilityservice|android\.permission\.SEND_SMS",
        r"TYPE_APPLICATION_OVERLAY|SYSTEM_ALERT_WINDOW",
    )
]


def resource_facts(decode_dir: Path) -> Dict[str, Any]:
    """The facts `native_static.decode` returns, for a folder APKTool decoded."""
    obfuscated = 0
    files: List[str] = []
    strings: Dict[str, None] = {}
    for path in sorted((decode_dir / "res").rglob("*"), key=lambda p: p.parts):
        if not path.is_file():
            continue
        # Names of one letter are a sign of an obfuscator.
        suffix = path.suffix.lower()
        obfuscated += len(path.stem) == 1 and suffix in (".xml", ".png", ".jpg")
        if suffix not in (".xml", ".txt", ".json", ".properties"):
            continue
        try:
            content = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for rule in _SUSPICIOUS_RESOURCE_PATTERNS:
            matches = rule.findall(content)
            if matches:
                files.append(path.relative_to(decode_dir).as_posix())
                strings.update(dict.fromkeys(matches[:5]))
                break
    return {
        "obfuscated_count": obfuscated,
        "suspicious_files": files[:20],
        "suspicious_strings": list(strings)[:50],
        "colors": resource_colors(decode_dir / "res"),
    }


@dataclass
class ApktoolResult:
    """Output of APKTool decompilation."""
    available: bool = False
    apktool_version: str = ""
    decoded_manifest_xml: str = ""
    suspicious_resources: List[str] = field(default_factory=list)
    resource_strings: List[str] = field(default_factory=list)
    obfuscated_resource_count: int = 0
    error: Optional[str] = None
    # VIDE (CH11 T2): structural UI profile extracted before temp dir cleanup
    ui_profile: Dict[str, Any] = field(default_factory=dict)
    overlay_html_asset_count: int = 0


class ApktoolEngine:
    """
    Wraps the APKTool CLI for static resource decompilation.

    Decompilation runs in a temporary directory that is always cleaned up,
    even on failure.
    """

    def __init__(self, apktool_path: str = APKTOOL_PATH) -> None:
        self.apktool_path = apktool_path
        self._available: Optional[bool] = None

    def is_available(self) -> bool:
        if self.apktool_path != APKTOOL_PATH:
            return self._java_available()
        return bool(native_static.find_binary()) or self._java_available()

    def _java_available(self) -> bool:
        if self._available is None:
            binary = shutil.which(self.apktool_path)
            if not binary and self.apktool_path in ("apktool", APKTOOL_PATH):
                # Check workspace local tools directory
                workspace_root = Path(__file__).resolve().parents[3]
                local_bat = workspace_root / "tools" / "apktool" / "apktool.bat"
                if local_bat.exists():
                    binary = str(local_bat)
                    self.apktool_path = binary

            self._available = binary is not None
            if not self._available:
                logger.warning(
                    f"[APKTool] '{self.apktool_path}' not found in PATH or local tools dir. "
                    "Resource decompilation disabled. Install apktool for enhanced analysis."
                )
        return self._available

    def analyze(self, apk_path: str) -> ApktoolResult:
        """
        Decompile the APK using apktool and extract static intelligence.

        Returns ApktoolResult. If apktool is unavailable or fails, returns
        a result with available=False and no findings.
        """
        with tempfile.TemporaryDirectory(prefix="sudarshan_apktool_") as tmp_dir:
            out_dir = Path(tmp_dir) / "decompiled"
            try:
                if self.apktool_path != APKTOOL_PATH:
                    return self._run_and_analyze(apk_path, out_dir)
                facts = native_static.decode(apk_path, out_dir)
                return self._collect(out_dir, "sudarshan-static", facts)
            except native_static.LimitError as exc:
                # Never hand a resource-bomb APK to unbounded Java APKTool.
                logger.warning("[APKTool] native decode refused APK (%s); skipping Java fallback", exc)
                return ApktoolResult(available=False, error=str(exc))
            except (native_static.NativeError, OSError) as exc:
                logger.warning("[APKTool] native decode failed (%s), falling back to Java", exc)
            if not self._java_available():
                return ApktoolResult(available=False, error="native decode failed and apktool unavailable")
            try:
                return self._run_and_analyze(apk_path, Path(tmp_dir) / "java")
            except Exception as e:
                logger.error(f"[APKTool] Analysis failed for {apk_path}: {e}")
                return ApktoolResult(available=False, error=str(e))

    def _run_and_analyze(self, apk_path: str, out_dir: Path) -> ApktoolResult:
        """Run apktool and extract intelligence from decompiled output."""
        existed = out_dir.exists() or out_dir.is_symlink()
        try:
            proc = subprocess.run(
                [self.apktool_path, "d", "-f", "-o", str(out_dir), apk_path],
                capture_output=True,
                text=True,
                timeout=120,
            )
            if proc.returncode != 0:
                logger.warning(f"[APKTool] Non-zero exit: {proc.stderr[:500]}")
                if not existed:
                    shutil.rmtree(out_dir, ignore_errors=True)
                return ApktoolResult(available=False, error=f"apktool exited {proc.returncode}")

            # ── Extract version from stderr
            version_match = re.search(r"apktool\s+v?([\d.]+)", proc.stderr, re.IGNORECASE)
            version = version_match.group(1) if version_match else "unknown"

        except subprocess.TimeoutExpired:
            if not existed:
                shutil.rmtree(out_dir, ignore_errors=True)
            return ApktoolResult(available=False, error="apktool timed out after 120s")
        except FileNotFoundError:
            return ApktoolResult(available=False, error="apktool binary not found")
        except BaseException:
            if not existed:
                shutil.rmtree(out_dir, ignore_errors=True)
            raise

        return self._collect(out_dir, version)

    def _collect(
        self, out_dir: Path, version: str, facts: Optional[Dict[str, Any]] = None
    ) -> ApktoolResult:
        result = ApktoolResult(available=True, apktool_version=version)

        # ── Read decoded AndroidManifest.xml
        manifest_path = out_dir / "AndroidManifest.xml"
        if manifest_path.exists():
            try:
                result.decoded_manifest_xml = manifest_path.read_text(encoding="utf-8", errors="replace")
            except Exception as e:
                logger.warning(f"[APKTool] Could not read AndroidManifest.xml: {e}")

        # ── What the resource files say
        facts = facts or resource_facts(out_dir)
        result.obfuscated_resource_count = facts["obfuscated_count"]
        result.suspicious_resources = facts["suspicious_files"]
        result.resource_strings = facts["suspicious_strings"]
        if unreadable := facts.get("unreadable_files"):
            result.error = f"{unreadable} file(s) in the app are damaged or too large and were left out"
            logger.warning("[APKTool] %s", result.error)

        try:
            from sudarshan_core.engines.vide.static_profile import build_static_ui_profile

            profile, html_count = build_static_ui_profile(out_dir, facts["colors"])
            result.ui_profile = profile.to_dict()
            result.overlay_html_asset_count = html_count
        except Exception as e:
            logger.warning("[APKTool] VIDE static profile extraction failed: %s", e)

        logger.info(
            f"[APKTool] Analysis complete: {len(result.suspicious_resources)} suspicious resources, "
            f"{result.obfuscated_resource_count} obfuscated resource names, "
            f"manifest_len={len(result.decoded_manifest_xml)}"
        )
        return result
