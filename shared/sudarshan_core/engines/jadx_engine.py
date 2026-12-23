"""Class-level DEX fraud analysis. Set SUDARSHAN_ENABLE_JADX=true for Java source analysis."""
from __future__ import annotations

import logging
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

from sudarshan_core.analyzers import native_static

logger = logging.getLogger(__name__)

JADX_PATH: str = os.getenv("JADX_PATH", "jadx")

# ─── Source-level fraud pattern detectors ────────────────────────────────────
# Each pattern is a (label, compiled_regex) pair applied to decompiled .java source.

_FRAUD_PATTERNS = [
    ("ACCESSIBILITY_SERVICE",  re.compile(r"extends\s+AccessibilityService", re.IGNORECASE)),
    ("DEVICE_ADMIN",           re.compile(r"extends\s+DeviceAdminReceiver", re.IGNORECASE)),
    ("SMS_RECEIVER",           re.compile(r"SmsManager\.(sendTextMessage|sendMultipartTextMessage)", re.IGNORECASE)),
    ("OVERLAY_WINDOW",         re.compile(r"WindowManager\.LayoutParams\.TYPE_APPLICATION_OVERLAY", re.IGNORECASE)),
    ("DYNAMIC_CLASS_LOAD",     re.compile(r"(DexClassLoader|InMemoryDexClassLoader)\s*\(", re.IGNORECASE)),
    ("REFLECTION_INVOKE",      re.compile(r"getDeclaredMethod.*invoke|Class\.forName", re.IGNORECASE)),
    ("BANKING_KEYWORD",        re.compile(r"\b(sbi|hdfc|icici|axis|kotak|phonepe|paytm|bhim|googlepay)\b", re.IGNORECASE)),
    ("OTP_HARVEST",            re.compile(r"(getMessageBody|SmsMessage\.createFromPdu)", re.IGNORECASE)),
    ("OVERLAY_DRAW",           re.compile(r"WindowManager\.addView|canDrawOverlays", re.IGNORECASE)),
    ("C2_SOCKET",              re.compile(r"new\s+Socket\s*\(|SSLSocketFactory", re.IGNORECASE)),
]

# Limit per-file scan to avoid scanning enormous decompiled projects
_MAX_FILES_TO_SCAN: int = 500
_MAX_FILE_SIZE_BYTES: int = 512 * 1024  # 512 KB


@dataclass
class JadxResult:
    """Output of JADX decompilation and source analysis."""
    available: bool = False
    jadx_version: str = ""
    fraud_class_hits: List[str] = field(default_factory=list)   # e.g. ["ACCESSIBILITY_SERVICE:com.evil.SvcA"]
    suspicious_strings: List[str] = field(default_factory=list)
    dynamic_load_hits: List[str] = field(default_factory=list)
    decompiled_class_count: int = 0
    error: Optional[str] = None


def _java_enabled() -> bool:
    return os.getenv("SUDARSHAN_ENABLE_JADX", "").strip().lower() == "true"


#: Things ordinary library code does. Reported for the app's own classes only:
#: AndroidX alone filled the 50-entry list and pushed the sample off it. The
#: other labels are reported wherever they appear, because a sample can name
#: its classes anything it likes.
_COMMON_LABELS = frozenset({"REFLECTION_INVOKE", "BANKING_KEYWORD", "OVERLAY_DRAW", "C2_SOCKET"})
_LIBRARY_PACKAGES = (
    "androidx.", "android.support.", "kotlin.", "kotlinx.", "com.google.android.",
    "com.google.common.", "com.google.gson.", "okhttp3.", "okio.", "retrofit2.",
)


def _class_findings(classes: list[dict]) -> JadxResult:
    result = JadxResult(available=True, jadx_version="sudarshan-static",
                        decompiled_class_count=len(classes))
    urls = {}
    for fact in classes:
        name = fact["name"]
        parent = fact["superclass"].rsplit(".", 1)[-1]
        calls = {".".join(m.rsplit(".", 2)[-2:])
                 for m in fact["calls"] if "." in m}
        indicators = {
            "ACCESSIBILITY_SERVICE": parent == "AccessibilityService",
            "DEVICE_ADMIN": parent == "DeviceAdminReceiver",
            "SMS_RECEIVER": calls & {"SmsManager.sendTextMessage", "SmsManager.sendMultipartTextMessage"},
            "OVERLAY_WINDOW": fact["overlay_type"] and "WindowManager$LayoutParams.<init>" in calls,
            "DYNAMIC_CLASS_LOAD": calls & {"DexClassLoader.<init>", "InMemoryDexClassLoader.<init>"},
            "REFLECTION_INVOKE": "Class.forName" in calls or
                {"Class.getDeclaredMethod", "Method.invoke"} <= calls,
            "BANKING_KEYWORD": fact["banking_keyword"],
            "OTP_HARVEST": calls & {"SmsMessage.getMessageBody", "SmsMessage.createFromPdu"},
            "OVERLAY_DRAW": calls & {"WindowManager.addView", "Settings.canDrawOverlays"},
            "C2_SOCKET": "Socket.<init>" in calls or any(x.startswith("SSLSocketFactory.") for x in calls),
        }
        for label, matched in indicators.items():
            if matched and not (
                label in _COMMON_LABELS and name.startswith(_LIBRARY_PACKAGES)
            ):
                target = (result.dynamic_load_hits if label == "DYNAMIC_CLASS_LOAD"
                          else result.fraud_class_hits)
                target.append(f"{label}:{name}")
        for s in fact["strings"]:
            if re.fullmatch(r'https?://[^"]{8,200}', s):
                urls[s] = None
    result.fraud_class_hits = sorted(
        dict.fromkeys(result.fraud_class_hits),
        key=lambda hit: hit.split(":")[0] in _COMMON_LABELS,
    )[:50]
    result.dynamic_load_hits = list(dict.fromkeys(result.dynamic_load_hits))[:20]
    result.suspicious_strings = list(urls)[:30]
    return result


class JadxEngine:
    """
    Analyze native class facts or explicitly requested JADX source.
    """

    def __init__(self, jadx_path: str = JADX_PATH) -> None:
        self.jadx_path = jadx_path
        self._available: Optional[bool] = None

    def is_available(self) -> bool:
        if self.jadx_path != JADX_PATH:
            return self._java_available()
        return self._java_available() if _java_enabled() else bool(native_static.find_binary())

    def _java_available(self) -> bool:
        if self._available is None:
            binary = shutil.which(self.jadx_path)
            if not binary and self.jadx_path in ("jadx", JADX_PATH):
                # Check workspace local tools directory
                workspace_root = Path(__file__).resolve().parents[3]
                local_bat = workspace_root / "tools" / "jadx" / "bin" / "jadx.bat"
                if local_bat.exists():
                    binary = str(local_bat)
                    self.jadx_path = binary

            self._available = binary is not None
            if not self._available:
                logger.warning(
                    f"[JADX] '{self.jadx_path}' not found in PATH or local tools dir. "
                    "Java source decompilation disabled. Install jadx for enhanced analysis."
                )
        return self._available

    def analyze(self, apk_path: str) -> JadxResult:
        """
        Scan DEX classes for fraud-relevant patterns.

        Returns JadxResult. If JADX is unavailable or fails, returns a result
        with available=False and no findings.
        """
        if self.jadx_path != JADX_PATH and not self._java_available():
            return JadxResult(error="configured jadx path unavailable")
        if not _java_enabled():
            try:
                return _class_findings(native_static.scan(apk_path)["classes"])
            except (native_static.NativeError, KeyError, TypeError) as exc:
                logger.warning("[JADX] native DEX scan failed (%s), Java disabled", exc)
                return JadxResult(error=str(exc))
        if not self._java_available():
            return JadxResult(error="jadx not found in PATH")

        with tempfile.TemporaryDirectory(prefix="sudarshan_jadx_") as tmp_dir:
            out_dir = Path(tmp_dir) / "src"
            try:
                return self._run_and_analyze(apk_path, out_dir)
            except Exception as e:
                logger.error(f"[JADX] Analysis failed for {apk_path}: {e}")
                return JadxResult(available=False, error=str(e))

    def _run_and_analyze(self, apk_path: str, out_dir: Path) -> JadxResult:
        """Run JADX and scan decompiled Java source for fraud patterns."""
        try:
            proc = subprocess.run(
                [
                    self.jadx_path,
                    "--output-dir", str(out_dir),
                    "--show-bad-code",      # Include classes that failed full decompilation
                    "--no-res",             # Skip resources (APKTool handles those)
                    "--threads-count", "4",
                    apk_path,
                ],
                capture_output=True,
                text=True,
                timeout=180,
            )

            # JADX can exit non-zero even with partial success - check output dir
            if not out_dir.exists() or not any(out_dir.rglob("*.java")):
                error_snippet = proc.stderr[:500] if proc.stderr else "no output produced"
                return JadxResult(available=False, error=f"JADX produced no output: {error_snippet}")

            # Parse version from stderr
            version_match = re.search(r"jadx\s+version\s*([\d.]+)", proc.stderr, re.IGNORECASE)
            version = version_match.group(1) if version_match else "unknown"

        except subprocess.TimeoutExpired:
            return JadxResult(available=False, error="JADX timed out after 180s")
        except FileNotFoundError:
            return JadxResult(available=False, error="JADX binary not found")

        result = JadxResult(available=True, jadx_version=version)
        java_files = list(out_dir.rglob("*.java"))[:_MAX_FILES_TO_SCAN]
        result.decompiled_class_count = len(java_files)

        for java_file in java_files:
            if java_file.stat().st_size > _MAX_FILE_SIZE_BYTES:
                continue
            try:
                source = java_file.read_text(encoding="utf-8", errors="replace")
            except Exception:
                continue

            class_name = java_file.stem

            for label, pattern in _FRAUD_PATTERNS:
                if pattern.search(source):
                    hit = f"{label}:{class_name}"
                    if label == "DYNAMIC_CLASS_LOAD":
                        result.dynamic_load_hits.append(hit)
                    else:
                        result.fraud_class_hits.append(hit)

            # Extract short suspicious string literals (URLs, tokens, C2 addresses)
            for m in re.finditer(r'"(https?://[^"]{8,200})"', source):
                url = m.group(1)
                if url not in result.suspicious_strings:
                    result.suspicious_strings.append(url)
                    if len(result.suspicious_strings) >= 30:
                        break

        # Deduplicate
        result.fraud_class_hits   = list(dict.fromkeys(result.fraud_class_hits))[:50]
        result.dynamic_load_hits  = list(dict.fromkeys(result.dynamic_load_hits))[:20]
        result.suspicious_strings = list(dict.fromkeys(result.suspicious_strings))[:30]

        logger.info(
            f"[JADX] Analysis complete: {result.decompiled_class_count} classes, "
            f"{len(result.fraud_class_hits)} fraud hits, "
            f"{len(result.dynamic_load_hits)} dynamic load hits"
        )
        return result
