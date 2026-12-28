"""
SUDARSHAN - Standalone Analysis Engine Microservice
===================================================
FastAPI REST microservice responsible for executing all static & dynamic
APK analysis operations inside the containerized environment.

Port: 8001
Internal URL: http://analysis-engine:8001
"""

import asyncio
import hashlib
import logging
import os
import shutil
import tempfile
import time
import uuid
from typing import Any, Dict, Optional
from pathlib import Path
from dotenv import load_dotenv

# Load environment variables from root .env file
_env_path = Path(__file__).resolve().parents[2] / ".env"
if not _env_path.exists():
    _env_path = Path(__file__).resolve().parent / ".env"
load_dotenv(dotenv_path=_env_path)

from fastapi import FastAPI, File, HTTPException, UploadFile, BackgroundTasks, Query
from pydantic import BaseModel, Field

# Heavy static/dynamic engines (Androguard, APKTool, JADX, Frida, VIDE, MobSF)
# are imported lazily inside handlers/pipeline so importing this service while
# idle does not pay Androguard's ~1s import & memory footprint.
from sudarshan_core.async_tools import finish
from sudarshan_core.engines.dynamic_budget import DYNAMIC_MAX_WALL_TIME_SECONDS

# ─── Structured Logging Configuration ───────────────────────────────────────
# CRITICAL: Androguard at DEBUG level generates tens of thousands of log records
# per analysis (one per basic block per method per DEX). Each log record holds
# references to the call-site arguments, which keeps the entire DEX parse tree
# in memory indefinitely. On a 3.5 MB APK this alone can consume 2-3 GB.
# The container is capped at 4 GB; anything larger triggers Docker's OOM killer
# (exit 137) and takes the backend with it (dependency health-check fails).
#
# Androguard must run at WARNING in production. All Sudarshan subsystems use
# INFO so their operational logs are visible without the DEX-parser noise.
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
)
# Silence heavy third-party loggers that produce noise without value
for _noisy in ("androguard", "androguard.core", "androguard.core.analysis",
               "androguard.core.bytecodes", "androguard.core.analysis.analysis",
               "androguard.core.axml"):
    logging.getLogger(_noisy).setLevel(logging.WARNING)

try:
    import loguru
    loguru.logger.disable("androguard")
except ImportError:
    pass

logger = logging.getLogger("analysis-engine")

# Per-subsystem structured loggers used throughout this module
_log_mobsf   = logging.getLogger("[MOBSF]")
_log_frida   = logging.getLogger("[FRIDA]")
_log_adb     = logging.getLogger("[ADB]")
_log_analysis = logging.getLogger("[ANALYSIS]")
_log_risk    = logging.getLogger("[RISK]")

# The sandbox abstraction handles device-specific locking internally (in
# frida_sandbox.py via _device_lock_for) so concurrent jobs can target different
# devices simultaneously.

app = FastAPI(
    title="Sudarshan APK Analysis Engine Microservice",
    version="2.3.0",
    description="Containerized analysis engine executing APKTool, JADX, Androguard, Frida, and ADB."
)

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse
from sudarshan_core.security.internal_auth import HEADER_NAME, internal_service_token
from sudarshan_core.storage.run_artifacts import publish_run_artifacts


class _InternalServiceAuthMiddleware(BaseHTTPMiddleware):
    """Optional shared-secret gate for every route except health/status/docs."""

    _PUBLIC = frozenset({"/health", "/status", "/openapi.json", "/docs", "/redoc"})

    async def dispatch(self, request, call_next):
        if request.url.path in self._PUBLIC:
            return await call_next(request)
        expected = internal_service_token()
        if not expected:
            if os.getenv("SUDARSHAN_ENV", "").strip().lower() == "production":
                return JSONResponse(
                    status_code=503,
                    content={
                        "detail": (
                            "Analysis engine refuses unauthenticated requests in "
                            "production. Set ANALYSIS_ENGINE_INTERNAL_TOKEN."
                        )
                    },
                )
            return await call_next(request)
        import hmac
        if not hmac.compare_digest(request.headers.get(HEADER_NAME, ""), expected):
            return JSONResponse(status_code=401, content={"detail": "Unauthorized"})
        return await call_next(request)


app.add_middleware(_InternalServiceAuthMiddleware)


@app.on_event("startup")
async def _sandbox_containment_startup() -> None:
    """Fail closed in production when ADB/Frida targets bridge the host LAN."""
    from sudarshan_core.sandbox import load_sandbox_config
    from sudarshan_core.security.sandbox_containment import (
        audit_sandbox_connectivity,
        containment_strict_enabled,
        enforce_connectivity_policy,
    )

    cfg = load_sandbox_config()
    if containment_strict_enabled():
        enforce_connectivity_policy(cfg)
        return
    for finding in audit_sandbox_connectivity(cfg):
        log = logger.error if finding.severity == "error" else logger.warning
        log("[Containment] %s: %s", finding.code, finding.message)


# ── Request timeout vs. the dynamic wall clock ────────────────────────────────
#
# These two numbers have to be ordered correctly or the smaller one silently
# defines the system's real behaviour. ANALYSIS_TIMEOUT_SECONDS was 300 while
# the dynamic pipeline's own ceiling is DYNAMIC_MAX_WALL_TIME_SECONDS (1800), so
# a sample that legitimately used its dynamic budget was cancelled here with a
# 408 and its collected evidence discarded - the request timeout deciding the
# analysis policy by accident.
#
# The default is therefore DERIVED: the dynamic ceiling plus the static and
# reporting work that surrounds it (measured at ~120s: ~10s static with the
# stages in parallel, ~20s launch, a ~68s post-analysis tail for the explorer
# join, artifact and screenshot flush, and ~20s of final reporting), plus
# margin. ANALYSIS_TIMEOUT_SECONDS still overrides it for an operator who wants
# a tighter request bound.
#
# This is a REQUEST bound, not the analysis budget. The dynamic side stops
# itself at its own deadline and finalises; this only exists so a wedged
# pipeline cannot hold a connection forever.
_DYNAMIC_CEILING_SECONDS = DYNAMIC_MAX_WALL_TIME_SECONDS
_PIPELINE_OVERHEAD_SECONDS = int(os.getenv("ANALYSIS_PIPELINE_OVERHEAD_SECONDS", "300"))
DEFAULT_TIMEOUT_SECONDS = int(
    os.getenv(
        "ANALYSIS_TIMEOUT_SECONDS",
        str(_DYNAMIC_CEILING_SECONDS + _PIPELINE_OVERHEAD_SECONDS),
    )
)
UPLOADS_DIR = Path(os.getenv("UPLOADS_DIR", "/app/uploads"))
UPLOADS_DIR.mkdir(parents=True, exist_ok=True)

# Tool wrappers are stateless; create them lazily on first use and reuse them
# so neither import time nor /status polling pays repeated constructor/probe overhead.
_apktool = None
_jadx = None


def _get_apktool():
    global _apktool
    if _apktool is None:
        from sudarshan_core.engines.apktool_engine import ApktoolEngine
        _apktool = ApktoolEngine()
    return _apktool


def _get_jadx():
    global _jadx
    if _jadx is None:
        from sudarshan_core.engines.jadx_engine import JadxEngine
        _jadx = JadxEngine()
    return _jadx


def _mobsf_enabled() -> bool:
    """MobSF is opt-in (SUDARSHAN_ENABLE_MOBSF=true) because scans take minutes."""
    return (
        os.getenv("SUDARSHAN_ENABLE_MOBSF", "").strip().lower() in ("1", "true", "yes", "on")
        and bool(os.getenv("MOBSF_HOST", "").strip())
    )


def _compute_file_sha256(path: str) -> str:
    hasher = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(HASH_CHUNK_BYTES):
            hasher.update(chunk)
    return hasher.hexdigest()


def _flags_to_dict(flags: Any) -> Dict[str, Any]:
    if hasattr(flags, "model_dump"):
        return flags.model_dump()
    if hasattr(flags, "dict"):
        return flags.dict()
    if isinstance(flags, dict):
        return dict(flags)
    return {k: v for k, v in vars(flags).items() if not k.startswith("_")}

# Bound how many analyses run at once. Each one occupies a worker thread and
# spawns APKTool/JADX subprocesses, and the container is capped at cpus: 2.0.
STATIC_MAX_CONCURRENCY = int(os.getenv("STATIC_MAX_CONCURRENCY", os.getenv("MAX_CONCURRENT_ANALYSES", "5")))
_analysis_slots = asyncio.Semaphore(STATIC_MAX_CONCURRENCY)

DYNAMIC_MAX_CONCURRENCY = int(os.getenv("DYNAMIC_MAX_CONCURRENCY", "2"))
_dynamic_slots = asyncio.Semaphore(DYNAMIC_MAX_CONCURRENCY)

# ─── Upload limits ────────────────────────────────────────────────────────────
# Uploads were previously unbounded: the read loop ran until the stream ended, so
# one request could fill the shared volume. Real banking APKs top out around
# 150 MB; 200 MB leaves headroom without making disk exhaustion cheap.
MAX_UPLOAD_BYTES = int(os.getenv("MAX_UPLOAD_BYTES", str(200 * 1024 * 1024)))
UPLOAD_CHUNK_BYTES = 8 * 1024 * 1024      # streaming write size
HASH_CHUNK_BYTES = 64 * 1024              # streaming hash read size

# Every APK is a ZIP archive. Extension checks alone let any file through.
#   PK\x03\x04 local header  ·  PK\x05\x06 empty  ·  PK\x07\x08 spanned
_ZIP_MAGIC = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")

# Default when the risk engine returns no confidence of its own.
DEFAULT_CONFIDENCE = 70.0

# ─── Async job store ──────────────────────────────────────────────────────────
# In-process, so it does NOT survive a restart and is not shared across workers.
# entrypoint.sh therefore pins --workers 1; with 2 workers a job created in one
# process 404s from the other. Externalising this (SQLite/Redis) is the real fix
# and is still open - see audit/03_Backend_Audit.md §3.
#
# It also used to grow without bound, holding every completed job's full report
# for the process lifetime. Finished jobs now expire.
JOBS: Dict[str, Dict[str, Any]] = {}
JOB_RETENTION_SECONDS = int(os.getenv("JOB_RETENTION_SECONDS", "3600"))
MAX_RETAINED_JOBS = int(os.getenv("MAX_RETAINED_JOBS", "200"))


def _evict_finished_jobs() -> None:
    """Drop finished jobs past their TTL, then cap total retained jobs."""
    now = time.monotonic()
    for jid in [
        jid for jid, j in JOBS.items()
        if j.get("finished_at") and now - j["finished_at"] > JOB_RETENTION_SECONDS
    ]:
        JOBS.pop(jid, None)

    if len(JOBS) > MAX_RETAINED_JOBS:
        finished = sorted(
            (j for j in JOBS.values() if j.get("finished_at")),
            key=lambda j: j["finished_at"],
        )
        for j in finished[: len(JOBS) - MAX_RETAINED_JOBS]:
            JOBS.pop(j["job_id"], None)


# ─── Data Contracts ───────────────────────────────────────────────────────────

class AnalyzePathRequest(BaseModel):
    object_key: str = Field(..., description="GCS object key for the APK file")
    sha256: Optional[str] = None
    timeout_seconds: Optional[int] = Field(default=DEFAULT_TIMEOUT_SECONDS, description="Per-request analysis timeout in seconds")
    skip_dynamic: bool = Field(default=False, description="Whether to skip dynamic analysis entirely")


class JobStatusResponse(BaseModel):
    job_id: str
    status: str
    progress_pct: int = 0
    error: Optional[str] = None
    result: Optional[Dict[str, Any]] = None


# ─── Health & Status Endpoints ────────────────────────────────────────────────

@app.get("/health")
def health():
    return {"status": "ok", "service": "analysis-engine"}


def _adb_connected() -> bool:
    """Blocking ADB probe - always call via a worker thread."""
    try:
        from sudarshan_core.sandbox import get_sandbox_provider

        provider = get_sandbox_provider()
        adb = provider.find_adb()
        if not adb:
            return False
        ok, out = provider.adb("devices", timeout=5)
        if not ok:
            return False
        lines = [line.strip() for line in out.splitlines()[1:] if line.strip()]
        return any("device" in line for line in lines)
    except Exception as e:
        logger.warning(f"[Status] ADB check failed: {e}")
        return False


@app.get("/status")
async def status():
    # Every probe here shells out. Run them concurrently off the loop rather
    # than serially on it.
    apktool = _get_apktool()
    jadx = _get_jadx()
    adb_connected, apktool_ok, jadx_ok = await asyncio.gather(
        asyncio.to_thread(_adb_connected),
        asyncio.to_thread(apktool.is_available),
        asyncio.to_thread(jadx.is_available),
    )

    return {
        "status": "ready",
        "tools": {
            "apktool": apktool_ok,
            "jadx": jadx_ok,
            "androguard": True,
            "mobsf_enabled": _mobsf_enabled(),
            "adb_connected": adb_connected,
        },
        "uploads_dir": str(UPLOADS_DIR),
        "default_timeout_seconds": DEFAULT_TIMEOUT_SECONDS,
        "static_max_concurrency": STATIC_MAX_CONCURRENCY,
        "dynamic_max_concurrency": DYNAMIC_MAX_CONCURRENCY,
    }


# ─── Core Analysis Pipeline Execution ────────────────────────────────────────

async def _execute_analysis_pipeline(
    apk_path: str,
    sha256_hash: str,
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
    skip_dynamic: bool = False,
) -> Dict[str, Any]:
    """Execute the full static & dynamic analysis pipeline with hard timeout protection."""
    from sudarshan_core.analyzers.apk_analyzer import analyze_apk
    from sudarshan_core.engines.classification_engine import classify_family
    from sudarshan_core.engines.frida_sandbox import run_frida_analysis
    from sudarshan_core.engines.pipeline_timing import PipelineTimer
    from sudarshan_core.engines.risk_engine import calculate_risk_score as compute_fraud_risk_score
    from sudarshan_core.engines.vide.pipeline import safe_run_vide_analysis
    from sudarshan_core.engines.vide.ui_profile import UIProfile
    from sudarshan_core.models.manifest import build_manifest
    from sudarshan_core.models.schemas import StaticAnalysisFlags
    from sudarshan_core.services.mobsf_client import MobSFAnalysisError, MobSFClient, MobSFNotAvailable
    from sudarshan_core.services.threat_correlator import correlate, extract_dynamic_urls

    timer = PipelineTimer(job_id=sha256_hash[:12], case_id=sha256_hash)
    logger.info(f"[Engine] Executing analysis pipeline for SHA-256: {sha256_hash} (Timeout: {timeout_seconds}s)")

    async def _run():
        # 1. Primary Static Analysis - Androguard, optional MobSF, APKTool, JADX in parallel
        apktool = _get_apktool()
        jadx = _get_jadx()

        async def _run_androguard():
            timer.stage_started("NATIVE_ANALYSIS")
            out = await asyncio.to_thread(analyze_apk, apk_path)
            static_err = getattr(out, "error", None)
            if static_err:
                timer.stage_failed("NATIVE_ANALYSIS", static_err)
            else:
                timer.stage_completed("NATIVE_ANALYSIS")
            return out

        androguard_task = asyncio.create_task(_run_androguard())

        # MobSF is opt-in enrichment (SUDARSHAN_ENABLE_MOBSF=true + MOBSF_HOST).
        mobsf_budget = int(os.getenv("MOBSF_MAX_SECONDS", "0") or "0")
        mobsf_opted_in = _mobsf_enabled()

        async def _run_mobsf() -> Optional[Dict[str, Any]]:
            client = MobSFClient()
            if not await client.is_available():
                return None
            timer.stage_started("MOBSF")
            try:
                if mobsf_budget > 0:
                    res = await asyncio.wait_for(
                        client.analyze(apk_path),
                        timeout=float(mobsf_budget),
                    )
                else:
                    res = await client.analyze(apk_path)
                timer.stage_completed("MOBSF")
                return res
            except asyncio.TimeoutError:
                timer.stage_failed("MOBSF", "MOBSF_MAX_SECONDS exceeded")
                logger.warning(
                    "[Engine] MobSF exceeded MOBSF_MAX_SECONDS=%ss; continuing without MobSF",
                    mobsf_budget,
                )
                return None
            except (MobSFAnalysisError, MobSFNotAvailable) as e:
                timer.stage_failed("MOBSF", str(e))
                logger.warning("[Engine] MobSF unavailable, continuing without it: %s", e)
                return None
            except Exception as e:
                timer.stage_failed("MOBSF", str(e))
                logger.warning("[Engine] MobSF failed unexpectedly, continuing without it: %s", e)
                return None

        async def _run_apktool():
            if await asyncio.to_thread(apktool.is_available):
                timer.stage_started("APKTOOL")
                res = await asyncio.to_thread(apktool.analyze, apk_path)
                timer.stage_completed("APKTOOL")
                return res
            return None

        async def _run_jadx():
            if await asyncio.to_thread(jadx.is_available):
                timer.stage_started("JADX")
                res = await asyncio.to_thread(jadx.analyze, apk_path)
                timer.stage_completed("JADX")
                return res
            return None

        if mobsf_opted_in:
            androguard_output, mobsf_res, apktool_res, jadx_res = await asyncio.gather(
                androguard_task,
                _run_mobsf(),
                _run_apktool(),
                _run_jadx(),
            )
        else:
            androguard_output, apktool_res, jadx_res = await asyncio.gather(
                androguard_task,
                _run_apktool(),
                _run_jadx(),
            )
            mobsf_res = None

        package_name = androguard_output.package_name
        permissions = list(androguard_output.permissions or [])
        flags_dict = _flags_to_dict(androguard_output.flags)
        suspicious_strings = list(getattr(androguard_output, "suspicious_strings", []) or [])

        if mobsf_res:
            mobsf_client = MobSFClient()
            package_name = mobsf_client.merge_package(package_name, mobsf_res)
            permissions = mobsf_client.merge_permissions(permissions, mobsf_res)
            flags_dict = mobsf_client.merge_flags(flags_dict, mobsf_res)
        dangerous_perms = MobSFClient.dangerous_permissions(permissions, mobsf_res)

        if apktool_res and apktool_res.available:
            suspicious_strings = list(dict.fromkeys(
                suspicious_strings + (apktool_res.resource_strings or [])
            ))[:100]

        if jadx_res and jadx_res.available:
            for hit in jadx_res.fraud_class_hits:
                label = hit.split(":")[0]
                if label == "ACCESSIBILITY_SERVICE":
                    flags_dict["has_accessibility_abuse"] = True
                elif label == "SMS_RECEIVER":
                    flags_dict["has_sms_read_write"] = True
                # Not OVERLAY_DRAW: adding a window is how any app shows a popup.
                elif label == "OVERLAY_WINDOW":
                    flags_dict["has_system_alert_window"] = True
                elif label == "DEVICE_ADMIN":
                    flags_dict["has_device_admin"] = True
                elif label == "DYNAMIC_CLASS_LOAD":
                    flags_dict["has_dynamic_code_loading"] = True
            suspicious_strings = list(dict.fromkeys(
                suspicious_strings + (jadx_res.suspicious_strings or [])
            ))[:100]

        manifest_flags_dict = {
            **flags_dict,
            "dangerous_permissions": permissions,
            "all_permissions": permissions,
            "activities": (mobsf_res or {}).get("activities", []),
            "services_list": (mobsf_res or {}).get("services", []),
            "receivers": (mobsf_res or {}).get("receivers", []),
        }
        if apktool_res and apktool_res.decoded_manifest_xml:
            manifest_flags_dict["decoded_manifest_xml"] = apktool_res.decoded_manifest_xml
        if jadx_res and jadx_res.fraud_class_hits:
            manifest_flags_dict["jadx_fraud_hits"] = jadx_res.fraud_class_hits

        # 3. Investigation Manifest Generation (blocking disk I/O)
        analysis_mode_str = "androguard+mobsf" if mobsf_res else "androguard"
        app_label = getattr(androguard_output, "app_label", "") or ""
        # MobSF describes the certificate in prose, without the fingerprint the
        # signer check compares, so it adds to our own fields.
        certificate = {
            **((mobsf_res or {}).get("certificate") or {}),
            **androguard_output.certificate,
        }
        timer.stage_started("MANIFEST")
        manifest = await asyncio.to_thread(
            build_manifest,
            sha256=sha256_hash,
            package_name=package_name,
            flags_dict=manifest_flags_dict,
            analysis_mode=analysis_mode_str,
            app_name=(mobsf_res or {}).get("app_name") or app_label or None,
            all_permissions=permissions,
            dangerous_permissions=dangerous_perms,
            activities=(mobsf_res or {}).get("activities", []),
            services=(mobsf_res or {}).get("services", []),
            receivers=(mobsf_res or {}).get("receivers", []),
        )

        manifest_dir = UPLOADS_DIR / sha256_hash
        await asyncio.to_thread(manifest_dir.mkdir, parents=True, exist_ok=True)
        await asyncio.to_thread(manifest.to_file, manifest_dir / "manifest.json")
        timer.stage_completed("MANIFEST")

        # 4. Dynamic Sandbox Analysis via Frida & ADB
        #
        # Access is serialised per-device by frida_sandbox.py's internal
        # _device_lock_for. Jobs targeting different devices will run in parallel.
        dynamic_result: Optional[Dict] = None
        if skip_dynamic:
            logger.info("Skipping dynamic analysis per user request (skip_dynamic=True).")
            dynamic_result = {
                "available": False,
                "runtime_requested": False,
                "runtime_attempted": False,
                "engine": "frida",
                "dynamic_status": "SKIPPED_BY_USER",
                "error": "Dynamic analysis skipped by user request",
            }
        else:
            timer.stage_started("AGENTIC_EXPLORER")
            try:
                async with _dynamic_slots:
                    dynamic_result = await run_frida_analysis(
                        apk_path=apk_path,
                        package_name=package_name,
                        # Static->dynamic bridge: the explorer needs the declared permission
                        # set to tell expected capability from unexpected at runtime.
                        static_findings={
                            "permissions": permissions,
                            "flags": manifest_flags_dict,
                            "app_label": app_label,
                        },
                    )
                timer.stage_completed("AGENTIC_EXPLORER")
            except Exception as dyn_exc:
                # One failed stage must not invalidate the analysis. An
                # exception here used to propagate out of the pipeline, the
                # endpoint returned 500, and the gateway failed closed - the
                # completed static analysis was thrown away with it.
                logger.error("[Engine] Dynamic stage raised: %s", dyn_exc, exc_info=True)
                timer.stage_failed("AGENTIC_EXPLORER", str(dyn_exc))
                dynamic_result = {
                    "available": False,
                    "runtime_requested": True,
                    "runtime_attempted": True,
                    "engine": "frida",
                    "dynamic_status": "FAILED",
                    "error": f"{type(dyn_exc).__name__}: {str(dyn_exc)[:300]}",
                    "error_type": type(dyn_exc).__name__,
                }

        # 5. mitmproxy HAR attribution
        if dynamic_result and isinstance(dynamic_result, dict):
            _net = dynamic_result.get("network_collection") or {}
            dynamic_result["mitmproxy_flows_added"] = int(
                _net.get("har_entries_in_window", 0) or 0
            )

        # 6. Classification, Threat Correlation & Risk Scoring (exact parity with gateway)
        flags_model = StaticAnalysisFlags(**{
            k: v for k, v in flags_dict.items()
            if k in StaticAnalysisFlags.model_fields
        })
        family_name, matched_rule = classify_family(flags_model)
        ai_confidence = 1.0 if family_name == "Unknown" else 1.2

        timer.stage_started("THREAT_CORRELATION")
        threat_corr = await correlate(
            sha256=sha256_hash,
            urls=flags_dict.get("hardcoded_urls_ips", []),
            package_name=package_name,
            dynamic_urls=extract_dynamic_urls(dynamic_result),
        )
        timer.stage_completed("THREAT_CORRELATION")

        if threat_corr.get("known_family") and family_name == "Unknown":
            family_name = threat_corr["known_family"]
            ai_confidence = 1.15

        if dynamic_result and isinstance(dynamic_result, dict):
            dynamic_result["has_high_risk_capabilities"] = bool(
                flags_dict.get("has_accessibility_abuse")
                or flags_dict.get("has_system_alert_window")
                or flags_dict.get("has_sms_read_write")
            )

        suspect_ui = None
        if apktool_res and apktool_res.available and apktool_res.ui_profile:
            suspect_ui = UIProfile.from_dict(apktool_res.ui_profile)

        timer.stage_started("VIDE_DYNAMIC")
        vide_result = await asyncio.to_thread(
            safe_run_vide_analysis,
            suspect_profile=suspect_ui,
            dynamic_result=dynamic_result,
            package_name=package_name or "",
            certificate=certificate,
            apktool_available=bool(apktool_res and apktool_res.available),
        )
        timer.stage_completed("VIDE_DYNAMIC")

        timer.stage_started("RISK")
        risk_output = await asyncio.to_thread(
            compute_fraud_risk_score,
            flags=flags_dict,
            ai_confidence=ai_confidence,
            dynamic_result=dynamic_result,
            correlation_result=threat_corr,
            family=family_name,
            all_permissions=permissions,
            vide_result=vide_result,
        )
        timer.stage_completed("RISK")

        # MobSF is the only source for component inventory and AppSec score.
        # When it is not configured these stay empty/None - they are NOT
        # invented.
        mobsf = mobsf_res or {}
        analysis_mode = "androguard+mobsf" if mobsf_res else "androguard"
        resolved_app_name = mobsf.get("app_name") or app_label or package_name
        static_error = getattr(androguard_output, "error", None)

        return {
            "sha256": sha256_hash,
            "package_name": package_name,
            "app_name": resolved_app_name,
            "version_name": mobsf.get("version_name") or getattr(androguard_output, "version_name", None),
            "apk_size": mobsf.get("size") or getattr(androguard_output, "apk_size", None),
            "analysis_mode": analysis_mode,
            "family_classification": family_name,
            "matched_rule": matched_rule,
            "base_score": risk_output["base_score"],
            "ai_confidence_multiplier": risk_output["ai_confidence_multiplier"],
            "final_risk_score": risk_output["final_risk_score"],
            "risk_band": risk_output["risk_band"],
            "verdict": risk_output.get("verdict", risk_output["risk_band"]),
            "execution_assertions": risk_output.get("execution_assertions"),
            "incomplete_exercise": bool(risk_output.get("incomplete_exercise", False)),
            "confidence": risk_output.get("confidence", DEFAULT_CONFIDENCE),
            "recommended_action": risk_output.get("recommended_action", ""),
            "frs_breakdown": risk_output.get("frs_breakdown", {}),
            "risk_explanation": risk_output.get("risk_explanation", {}),
            "threat_scenario_table": risk_output.get("threat_scenario_table", []),
            "all_permissions": permissions,
            "dangerous_perms": dangerous_perms,
            "dangerous_apis_found_raw": flags_dict.get("dangerous_apis_found", []),
            "hardcoded_urls_ips": flags_dict.get("hardcoded_urls_ips", []),
            "targets_indian_banks": flags_dict.get("targets_indian_banks", False),
            "indian_bank_packages_found": flags_dict.get("indian_bank_packages_found", []),
            "has_accessibility_abuse": flags_dict.get("has_accessibility_abuse", False),
            "has_sms_read_write": flags_dict.get("has_sms_read_write", False),
            "has_system_alert_window": flags_dict.get("has_system_alert_window", False),
            "obfuscation_score": flags_dict.get("obfuscation_score", 0.0),
            "has_reflection": flags_dict.get("has_reflection", False),
            "has_concealed_payload": flags_dict.get("has_concealed_payload", False),
            "concealment_evidence": flags_dict.get("concealment_evidence", []),
            "limited_static_visibility": flags_dict.get("limited_static_visibility", False),
            "has_device_admin": flags_dict.get("has_device_admin", False),
            "has_dynamic_code_loading": flags_dict.get("has_dynamic_code_loading", False),
            "threat_correlation": threat_corr,
            "dynamic_result": dynamic_result,
            "dynamic_available": bool(
                dynamic_result
                and (
                    dynamic_result.get("available")
                    or dynamic_result.get("runtime_attempted")
                )
            ),
            "fraud_workflow": dynamic_result.get("fraud_workflow") if dynamic_result else None,
            "suspicious_strings": suspicious_strings,

            # MobSF-derived. Empty/None when MobSF is not configured - never faked.
            "manifest_findings": mobsf.get("manifest_analysis", []),
            "code_findings": mobsf.get("code_analysis", {}).get("findings", []),
            "activities": mobsf.get("activities", [])[:20],
            "services_list": mobsf.get("services", [])[:10],
            "receivers": mobsf.get("receivers", [])[:10],
            "providers": mobsf.get("providers", [])[:20],
            "exported_activities": mobsf.get("exported_activities", []),
            "exported_services": mobsf.get("exported_services", []),
            "exported_receivers": mobsf.get("exported_receivers", []),
            "binary_analysis": mobsf.get("binary_analysis", []),
            "network_security": mobsf.get("network_security", {}),
            "trackers": mobsf.get("trackers", []),
            "emails": mobsf.get("emails", [])[:50],
            "certificate": certificate,
            "domains": mobsf.get("domains", {}),
            "hardcoded_secrets": mobsf.get("hardcoded_secrets", []),
            "appsec_score": mobsf.get("appsec_score"),
            "mobsf_scan_hash": mobsf.get("scan_hash") or mobsf.get("hash"),
            "investigation_manifest": manifest.model_dump() if manifest else None,
            "apktool_enrichment": {
                "available": apktool_res.available if apktool_res else False,
                "suspicious_resources": apktool_res.suspicious_resources if apktool_res and apktool_res.available else [],
                "obfuscated_resource_count": apktool_res.obfuscated_resource_count if apktool_res and apktool_res.available else 0,
                "decoded_manifest_available": bool(apktool_res and apktool_res.decoded_manifest_xml),
                **({"error": apktool_res.error} if apktool_res and apktool_res.error else {}),
            } if apktool_res else None,
            "jadx_enrichment": {
                "available": jadx_res.available if jadx_res else False,
                "fraud_class_hits": jadx_res.fraud_class_hits if jadx_res and jadx_res.available else [],
                "dynamic_load_hits": jadx_res.dynamic_load_hits if jadx_res and jadx_res.available else [],
                "decompiled_class_count": jadx_res.decompiled_class_count if jadx_res and jadx_res.available else 0,
            } if jadx_res else None,

            # Lets a caller distinguish "nothing found" from "never computed".
            "analysis_completeness": {
                "static_androguard": not bool(static_error),
                "static_apktool": bool(apktool_res and apktool_res.available),
                "static_jadx": bool(jadx_res and jadx_res.available),
                "static_mobsf": mobsf_res is not None,
                "static_mobsf_enabled": mobsf_opted_in,
                "dynamic_frida": bool(dynamic_result and dynamic_result.get("available")),
                "threat_correlation": bool(threat_corr and threat_corr.get("available")),
                "vide_ui": bool(vide_result.get("visual_impersonation_detected")),
                **({"static_error": static_error} if static_error else {}),
            },
            "vide": vide_result,
            "_pipeline": {"stage_timings": timer.snapshot()["stage_timings"]},
        }

    # The timeout only has teeth now that every blocking step is dispatched to a
    # worker thread: wait_for can only cancel at an await point, and previously
    # there were none between the blocking calls.
    #
    # Caveat, stated honestly: cancelling an asyncio.to_thread call does NOT kill
    # the thread. On timeout the caller gets a 408 immediately and the loop is
    # freed, but any in-flight step runs to completion in the background. That is
    # bounded in practice - APKTool and JADX enforce their own 120s/180s
    # subprocess timeouts, and the semaphore slot is not released until the step
    # returns, so a stuck analysis consumes a slot rather than the whole service.
    # Truly pre-emptive cancellation needs a process pool; see 03_Backend_Audit.
    async with _analysis_slots:
        try:
            result = await asyncio.wait_for(_run(), timeout=float(timeout_seconds))
            
            # Phase 3 Durable Storage: Upload artifacts and persist canonically
            canonical_art_dir = UPLOADS_DIR / "sudarshan_artifacts" / sha256_hash
            manifest_dir = UPLOADS_DIR / sha256_hash

            try:
                # 1. The case folder holds this run's files and no earlier run's.
                dyn = result.get("dynamic_result") or result.get("dynamic_analysis")
                has_dyn_dir = isinstance(dyn, dict) and bool(dyn.get("artifact_dir"))
                stale = await asyncio.to_thread(
                    publish_run_artifacts,
                    [Path(dyn["artifact_dir"]) if has_dyn_dir else None, manifest_dir],
                    canonical_art_dir,
                )
                if has_dyn_dir and Path(dyn["artifact_dir"]).is_dir():
                    dyn["artifact_dir"] = str(canonical_art_dir)

                # 2. Upload artifacts to durable storage
                from sudarshan_core.storage.artifact_storage import get_storage
                storage = get_storage()

                for rel_path in stale:
                    await storage.delete(f"evidence/{sha256_hash}/{rel_path}")

                # Upload canonical artifacts (screenshots, graphs, timeline)
                # A run leaves hundreds of screenshots, so the folder is listed off
                # the event loop too.
                local_files = await asyncio.to_thread(
                    lambda: sorted(p for p in canonical_art_dir.rglob("*") if p.is_file())
                )
                for local_path in local_files:
                    rel_path = local_path.relative_to(canonical_art_dir).as_posix()
                    await storage.put_file(str(local_path), f"evidence/{sha256_hash}/{rel_path}")

                if manifest_dir.exists():
                    await asyncio.to_thread(shutil.rmtree, manifest_dir, ignore_errors=True)
            except Exception as e:
                logger.error(f"[Engine] Failed to publish artifacts for {sha256_hash}: {e}")

            return result
        except asyncio.TimeoutError:
            logger.error(f"[Engine] Analysis hard timeout exceeded ({timeout_seconds}s) for {sha256_hash}")
            raise HTTPException(
                status_code=408,
                detail=(
                    f"Analysis engine timeout exceeded ({timeout_seconds}s). "
                    "The request was abandoned; any in-flight tool invocation is "
                    "bounded by its own subprocess timeout."
                ),
            )


# ─── Input validation ─────────────────────────────────────────────────────────

def _resolve_upload_path(raw: str) -> Path:
    """
    Resolve a caller-supplied path and require it to live inside UPLOADS_DIR.

    The previous check was `Path(raw).exists()` and nothing else, so any readable
    path in the container could be fed to Androguard/APKTool/JADX and the 404
    body echoed the input back - a filesystem oracle. resolve() collapses
    '..' and symlinks before the containment test, so neither can escape.

    Errors are deliberately generic and never echo `raw`.
    """
    root = UPLOADS_DIR.resolve()
    try:
        candidate = Path(raw).resolve()
    except (OSError, RuntimeError):
        raise HTTPException(status_code=400, detail="Invalid file path.")

    if not candidate.is_relative_to(root):
        logger.warning("[Engine] Rejected out-of-tree analyze path: %r", raw)
        raise HTTPException(
            status_code=400,
            detail="file_path must reference a file inside the shared uploads volume.",
        )
    if not candidate.is_file():
        raise HTTPException(status_code=404, detail="File not found in shared uploads volume.")
    return candidate


def _reject_non_apk(head: bytes, filename: Optional[str]) -> None:
    """Extension plus ZIP magic. Extension alone accepts any content."""
    if not filename or not filename.lower().endswith(".apk"):
        raise HTTPException(status_code=400, detail="Invalid file type. Only .apk files are allowed.")
    if not head.startswith(_ZIP_MAGIC):
        raise HTTPException(
            status_code=400,
            detail="File is not a valid APK (missing ZIP archive signature).",
        )


# ─── API Routes ───────────────────────────────────────────────────────────────

@app.post("/api/v1/analyze")
async def analyze_path(req: AnalyzePathRequest):
    """
    Synchronous analysis endpoint - downloads payload from ArtifactStorage.
    """
    import tempfile
    import os
    import sys
    from pathlib import Path
    
    # Add shared to path
    if str(Path(__file__).resolve().parents[2]) not in sys.path:
        sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
        
    from sudarshan_core.storage.artifact_storage import get_storage
    storage = get_storage()
    apks_dir = UPLOADS_DIR / "apks"
    apks_dir.mkdir(parents=True, exist_ok=True)
    fd, temp_path = tempfile.mkstemp(
        suffix=".apk",
        prefix=f"sudarshan_{(req.sha256 or 'engine')[:16]}_",
        dir=str(apks_dir),
    )
    os.close(fd)
    
    try:
        await storage.get_file(req.object_key, temp_path)
    except Exception as e:
        logger.exception(f"Failed to download payload {req.object_key} from ArtifactStorage: {e}")
        try:
            os.remove(temp_path)
        except OSError:
            pass
        raise HTTPException(status_code=404, detail="Payload not found.")

    sha256_hash = (req.sha256 or "").strip()
    if not sha256_hash:
        sha256_hash = await asyncio.to_thread(_compute_file_sha256, temp_path)

    try:
        return await _execute_analysis_pipeline(
            apk_path=str(temp_path),
            sha256_hash=sha256_hash,
            timeout_seconds=req.timeout_seconds or DEFAULT_TIMEOUT_SECONDS,
            skip_dynamic=req.skip_dynamic,
        )
    finally:
        try:
            await asyncio.to_thread(os.remove, temp_path)
        except OSError:
            pass


@app.post("/api/v1/analyze/upload")
async def analyze_upload(
    file: UploadFile = File(...),
    skip_dynamic: bool = False,
):
    """
    Direct file upload analysis endpoint.
    """
    hasher = hashlib.sha256()
    total = 0
    temp_path: Optional[str] = None

    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix=".apk", dir=UPLOADS_DIR) as tmp:
            temp_path = tmp.name
            first = True
            while chunk := await file.read(UPLOAD_CHUNK_BYTES):
                if first:
                    # Validate before a single byte is committed to the volume.
                    _reject_non_apk(chunk[:4], file.filename)
                    first = False

                total += len(chunk)
                if total > MAX_UPLOAD_BYTES:
                    raise HTTPException(
                        status_code=413,
                        detail=f"APK exceeds the {MAX_UPLOAD_BYTES // (1024 * 1024)} MB limit.",
                    )

                # A thread cannot be cancelled, so the file stays open until it ends.
                await finish(asyncio.to_thread(lambda: (hasher.update(chunk), tmp.write(chunk))))

            if first:
                raise HTTPException(status_code=400, detail="Empty upload.")

        return await _execute_analysis_pipeline(
            apk_path=temp_path,
            sha256_hash=hasher.hexdigest(),
            skip_dynamic=skip_dynamic,
        )
    finally:
        # Remove the sample AND the per-analysis manifest directory. The latter
        # was previously never cleaned, so the shared volume grew without bound.
        if temp_path and os.path.exists(temp_path):
            try:
                await finish(asyncio.to_thread(os.remove, temp_path))
            except OSError as e:
                logger.warning("[Engine] Could not remove temp upload %s: %s", temp_path, e)


@app.post("/api/v1/analyze/async")
async def analyze_async(
    req: AnalyzePathRequest,
    background_tasks: BackgroundTasks,
):
    """
    Asynchronous job submission endpoint - returns job_id for polling.
    """
    # Validate the path up front so a bad request fails fast with 400 rather
    # than becoming a job that reports FAILED later. Same containment rule as
    # the synchronous endpoint - this path used req.file_path unchecked.
    # apk_path = _resolve_upload_path(req.file_path)

    _evict_finished_jobs()

    job_id = str(uuid.uuid4())
    JOBS[job_id] = {
        "job_id": job_id,
        "status": "QUEUED",
        "progress_pct": 10,
        "error": None,
        "result": None,
        "created_at": time.monotonic(),
    }

    async def _async_task():
        JOBS[job_id]["status"] = "RUNNING"
        JOBS[job_id]["progress_pct"] = 30
        
        import tempfile
        import os
        import sys
        from pathlib import Path
        
        # Add shared to path
        if str(Path(__file__).resolve().parents[2]) not in sys.path:
            sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
            
        from sudarshan_core.storage.artifact_storage import get_storage
        storage = get_storage()
        apks_dir = UPLOADS_DIR / "apks"
        apks_dir.mkdir(parents=True, exist_ok=True)
        fd, temp_path = tempfile.mkstemp(
            suffix=".apk",
            prefix=f"sudarshan_{(req.sha256 or 'engine')[:16]}_",
            dir=str(apks_dir),
        )
        os.close(fd)
        
        try:
            await storage.get_file(req.object_key, temp_path)
            sha256_hash = (req.sha256 or "").strip()
            if not sha256_hash:
                sha256_hash = await asyncio.to_thread(_compute_file_sha256, temp_path)
            res = await _execute_analysis_pipeline(
                apk_path=str(temp_path),
                sha256_hash=sha256_hash,
                timeout_seconds=req.timeout_seconds or DEFAULT_TIMEOUT_SECONDS,
                skip_dynamic=req.skip_dynamic,
            )
            JOBS[job_id]["status"] = "COMPLETED"
            JOBS[job_id]["progress_pct"] = 100
            JOBS[job_id]["result"] = res
        except Exception as e:
            logger.exception("[Engine] Job %s failed", job_id)
            JOBS[job_id]["status"] = "FAILED"
            JOBS[job_id]["error"] = str(e)
        finally:
            JOBS[job_id]["finished_at"] = time.monotonic()
            try:
                await asyncio.to_thread(os.remove, temp_path)
            except OSError:
                pass

    background_tasks.add_task(_async_task)
    return {"job_id": job_id, "status": "QUEUED"}


@app.get("/api/v1/status/{job_id}", response_model=JobStatusResponse)
def get_job_status(job_id: str):
    """Poll status of asynchronous analysis job."""
    if job_id not in JOBS:
        raise HTTPException(status_code=404, detail="Job ID not found")
    return JOBS[job_id]
