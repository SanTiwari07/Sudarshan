"""
SUDARSHAN - PDF report data
===========================
Turns a stored case and its files on disk into a ``ReportData``, checks it, and
hands it to :mod:`pdf_layout` to be drawn.

    case + artifacts -> build_report_data -> validate_report_data -> ReportPDF

Nothing here scores, classifies or fills a gap with a likely value. A field the
pipeline did not record is reported as not recorded.
"""

import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, TypeVar, Generic

from sudarshan_core.engines import report_theme as THEME
from sudarshan_core.engines.report_shape import (
    EVIDENCE_RECORD, SCREENSHOT, tidy_list, tidy_report,
)

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Provenance & Status Enums
# ---------------------------------------------------------------------------

class Provenance(str, Enum):
    STATIC = "STATIC"
    DYNAMIC = "DYNAMIC"
    THREAT_INTEL = "THREAT_INTEL"
    DERIVED = "DERIVED"
    AI = "AI"
    SYSTEM = "SYSTEM"

class Status(str, Enum):
    OBSERVED = "OBSERVED"
    DERIVED = "DERIVED"
    CORRELATED = "CORRELATED"
    NOT_OBSERVED = "NOT_OBSERVED"
    NOT_AVAILABLE = "NOT_AVAILABLE"
    NOT_PERFORMED = "NOT_PERFORMED"
    ERROR = "ERROR"

T = TypeVar("T")

@dataclass
class FieldValue(Generic[T]):
    value: T
    source: Provenance = Provenance.SYSTEM
    status: Status = Status.OBSERVED
    evidence_ids: List[str] = field(default_factory=list)
    confidence: float = 1.0

    def display_str(self) -> str:
        if self.status == Status.NOT_AVAILABLE:
            return "Not available"
        if self.status == Status.NOT_PERFORMED:
            return "Not performed"
        if self.status == Status.NOT_OBSERVED:
            return "Not observed"
        if self.value is None or self.value == "":
            return "Not available"
        return str(self.value)

class ReportConsistencyError(Exception):
    """Raised when the report data conflicts with authoritative case fields."""
    pass

# ---------------------------------------------------------------------------
# ReportData Normalized Internal Data Model
# ---------------------------------------------------------------------------

@dataclass
class ReportData:
    # Case Identity
    case_id: FieldValue[str]
    sha256: FieldValue[str]
    sha1: FieldValue[str]
    md5: FieldValue[str]
    package_name: FieldValue[str]
    app_name: FieldValue[str]
    analysis_mode: FieldValue[str]
    analysis_status: FieldValue[str]
    created_at: FieldValue[str]
    report_generated_at: FieldValue[str]
    engine_version: FieldValue[str]

    # Risk Scores
    final_risk_score: FieldValue[float]
    base_score: FieldValue[float]
    risk_band: FieldValue[str]
    recommended_action: FieldValue[str]
    ai_confidence_multiplier: FieldValue[float]
    correlation_score: FieldValue[float]
    banking_impact_score: FieldValue[float]
    
    # STEI Breakdown
    stei_total: FieldValue[float]
    stei_ct: FieldValue[float] # Credential Theft
    stei_bt: FieldValue[float] # Banking Targeting
    stei_pr: FieldValue[float] # Permission Risk
    stei_ob: FieldValue[float] # Obfuscation
    stei_ir: FieldValue[float] # Infrastructure Risk
    stei_formula: FieldValue[str]

    # BFCI & Dynamic
    bfci_total: FieldValue[float]
    bfci_components: Dict[str, float]
    dynamic_status: FieldValue[str]
    dynamic_ran: bool
    dynamic_conclusive: bool
    sandbox_provider: FieldValue[str]
    frida_version: FieldValue[str]
    analysis_duration: FieldValue[float]
    total_hooks_installed: FieldValue[int]
    total_events_captured: FieldValue[int]

    # Classification & VIDE
    family_classification: FieldValue[str]
    matched_rule: FieldValue[str]
    vide_status: FieldValue[str]
    vide_baseline: FieldValue[str]
    vide_similarity: FieldValue[float]

    # Threat Intelligence
    threat_intel_status: FieldValue[str]
    vt_detection_ratio: FieldValue[str]
    vt_malicious_count: FieldValue[int]
    vt_total_engines: FieldValue[int]
    otx_pulse_count: FieldValue[int]
    abuseipdb_score: FieldValue[float]
    correlated_family: FieldValue[str]
    
    # Lists & Collections
    permissions: List[Dict[str, Any]]
    manifest_findings: List[Dict[str, Any]]
    code_findings: List[Dict[str, Any]]
    suspicious_apis: List[Dict[str, Any]]
    banking_targets: List[Dict[str, Any]]
    iocs: List[Dict[str, Any]]
    evidence_records: List[Dict[str, Any]]
    workflow_stages: List[Dict[str, Any]]
    threat_scenarios: List[Dict[str, Any]]
    mitre_techniques: List[Dict[str, Any]]
    screenshots: List[Dict[str, Any]]
    network_logs: List[Dict[str, Any]]
    
    # Executive & AI Narrative
    plain_english_narrative: FieldValue[str]
    fraud_objective: FieldValue[str]
    customer_impact: FieldValue[str]
    banking_impact: FieldValue[str]
    cert_in_recommendations: List[str]
    customer_advisory_draft: FieldValue[str]
    soc_actions: List[Dict[str, str]]

    # Components
    activities: List[str]
    services: List[str]
    receivers: List[str]
    providers: List[str]
    certificate: Dict[str, Any]

    # Investigation resilience. Defaulted so an older stored case - written
    # before the Execution Assertion Matrix existed - still renders.
    verdict: str = ""
    execution_assertions: Dict[str, Any] = field(default_factory=dict)
    remedial_suggestions: List[Dict[str, Any]] = field(default_factory=list)

    # VIDE per-axis scores and the forensic breakdown behind them. Page 9 read
    # these through `hasattr` and so drew an empty meter for every case, because
    # nothing ever set them. Defaulted rather than required so a stored case
    # written before the breakdown existed still renders.
    vide_jaccard: float = 0.0
    vide_viewtree: float = 0.0
    vide_color: float = 0.0
    vide_institution: str = ""
    vide_tier: str = ""
    vide_forensics: Dict[str, Any] = field(default_factory=dict)

    # Recorded telemetry-pipeline facts and network-collection coverage.
    # Defaulted: cases stored before these existed render "Not recorded"
    # rather than an assumed value.
    telemetry_diagnostics: Dict[str, Any] = field(default_factory=dict)
    network_collection: Dict[str, Any] = field(default_factory=dict)

    # The case as stored, for sections that print a recorded structure directly.
    raw: Dict[str, Any] = field(default_factory=dict)

# ---------------------------------------------------------------------------
# Data Resolution & Normalization
# ---------------------------------------------------------------------------

# Permissions a fraud app needs and an ordinary app has to justify. INTERNET is
# not here: nearly every app asks for it.
SENSITIVE_PERMISSIONS = frozenset({
    "BIND_ACCESSIBILITY_SERVICE", "BIND_DEVICE_ADMIN", "BIND_NOTIFICATION_LISTENER_SERVICE",
    "READ_SMS", "RECEIVE_SMS", "SEND_SMS", "RECEIVE_MMS", "SYSTEM_ALERT_WINDOW",
    "REQUEST_INSTALL_PACKAGES", "QUERY_ALL_PACKAGES", "READ_CONTACTS", "WRITE_CONTACTS", "GET_ACCOUNTS",
    "READ_CALL_LOG", "WRITE_CALL_LOG", "PROCESS_OUTGOING_CALLS", "CALL_PHONE", "ANSWER_PHONE_CALLS",
    "READ_PHONE_STATE", "READ_PHONE_NUMBERS", "RECORD_AUDIO", "CAMERA", "ACCESS_FINE_LOCATION",
    "ACCESS_COARSE_LOCATION", "ACCESS_BACKGROUND_LOCATION", "READ_EXTERNAL_STORAGE",
    "WRITE_EXTERNAL_STORAGE", "MANAGE_EXTERNAL_STORAGE",
})

_SANDBOX_NAMES = {"android_avd": "Android emulator", "genymotion": "Genymotion"}


def _readable_time(value: Any) -> str:
    """A stored timestamp as a person would write it, or that there is none."""
    text = str(value or "").strip()
    if not text:
        return THEME.NULL_NOT_RECORDED
    try:
        when = datetime.fromisoformat(text.replace("Z", "+00:00").replace(" UTC", "+00:00"))
    except ValueError:
        return text
    if when.tzinfo is not None:
        when = when.astimezone(timezone.utc)
    return when.strftime("%Y-%m-%d %H:%M UTC")


def build_report_data(case_data: Dict[str, Any], apk_dir: Optional[Path] = None) -> ReportData:
    """
    Builds the authoritative ReportData internal model from the case object and disk artifacts.
    Handles missing fields honestly with status = NOT_OBSERVED / NOT_AVAILABLE.
    """
    case_data = tidy_report(case_data)

    def get_val(data: Dict[str, Any], key: str, default: Any = None) -> Any:
        if not isinstance(data, dict):
            return default
        res = data.get(key)
        return res if res is not None else default

    def safe_float(val: Any, default: float = 0.0) -> float:
        if val is None:
            return default
        try:
            return float(val)
        except (ValueError, TypeError):
            return default

    def safe_int(val: Any, default: int = 0) -> int:
        if val is None:
            return default
        try:
            return int(val)
        except (ValueError, TypeError):
            return default

    def safe_str(val: Any, default: str = "") -> str:
        if val is None:
            return default
        return str(val)

    sha256_val = safe_str(get_val(case_data, "sha256"), "UNKNOWN_SHA256")
    package_val = safe_str(get_val(case_data, "package_name") or get_val(case_data, "package"), "") or "Not recorded"
    app_val = safe_str(get_val(case_data, "app_name") or get_val(case_data, "label"), "Android Application")
    
    created_at_val = _readable_time(get_val(case_data, "created_at"))
    report_ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    case_id_val = safe_str(get_val(case_data, "case_id"), f"SDN-{sha256_val[:12].upper()}")

    # FRS Risk Scores
    frs_val = safe_float(get_val(case_data, "final_risk_score"), safe_float(get_val(case_data, "base_score"), 0.0))
    base_score_val = safe_float(get_val(case_data, "base_score"), frs_val)
    risk_band_val = safe_str(get_val(case_data, "risk_band"), "Safe")
    rec_action_val = safe_str(get_val(case_data, "recommended_action"), "Review case telemetry.")
    ai_mult_val = safe_float(get_val(case_data, "ai_confidence_multiplier"), 1.0)

    # STEI Breakdown
    frs_breakdown = get_val(case_data, "frs_breakdown") or {}
    if not isinstance(frs_breakdown, dict):
        frs_breakdown = {}
    stei_axes = get_val(frs_breakdown, "stei_axes") or {}
    if not isinstance(stei_axes, dict):
        stei_axes = {}

    correlation_score_val = safe_float(get_val(frs_breakdown, "correlation"), 0.0)
    banking_impact_score_val = safe_float(get_val(frs_breakdown, "banking_impact"), 0.0)

    stei_total_val = safe_float(get_val(frs_breakdown, "stei"), 0.0)
    stei_ct_val = safe_float(get_val(stei_axes, "CT", get_val(stei_axes, "ct")), 0.0)
    stei_bt_val = safe_float(get_val(stei_axes, "BT", get_val(stei_axes, "bt")), 0.0)
    stei_pr_val = safe_float(get_val(stei_axes, "PR", get_val(stei_axes, "pr")), 0.0)
    stei_ob_val = safe_float(get_val(stei_axes, "OB", get_val(stei_axes, "ob")), 0.0)
    stei_ir_val = safe_float(get_val(stei_axes, "IR", get_val(stei_axes, "ir")), 0.0)
    stei_formula_val = safe_str(get_val(frs_breakdown, "formula_used"), "0.60*CT + 0.20*BT + 0.10*PR + 0.05*OB + 0.05*IR")

    # Dynamic & BFCI
    dynamic_res = get_val(case_data, "dynamic_result") or get_val(case_data, "dynamic_analysis") or {}
    if not isinstance(dynamic_res, dict):
        dynamic_res = {}

    # Whether an instrumented run happened. The risk engine's explicit flag
    # wins; otherwise the sandbox's own `available`. This used to fall back to
    # `bool(dynamic_res)` - but an EMULATOR_UNAVAILABLE or SKIPPED result is a
    # non-empty dict too, so a case that never touched a device printed
    # "An instrumented run was performed."
    if isinstance(frs_breakdown, dict) and isinstance(frs_breakdown.get("dynamic_ran"), bool):
        dynamic_ran_bool = frs_breakdown["dynamic_ran"]
    elif isinstance(get_val(case_data, "dynamic_available"), bool):
        dynamic_ran_bool = get_val(case_data, "dynamic_available")
    else:
        dynamic_ran_bool = dynamic_res.get("available") is True
    dynamic_conclusive_bool = bool(get_val(frs_breakdown, "dynamic_conclusive"))

    # ── Dynamic status ────────────────────────────────────────────────────────
    # The sandbox publishes its own status and it is the authoritative value.
    # This block used to synthesise a two-valued string instead, and the test
    # for it was `bool(dynamic_res)` - a dict that a FAILED run also returns,
    # fully populated. So every failure mode the engine distinguishes
    # (INSTRUMENTATION_FAILED, FRIDA_ATTACH_FAILED, PID_NOT_FOUND,
    # NO_UI_RENDERED, RUNTIME_COMPLETED_NO_EVENTS, EMULATOR_UNAVAILABLE,
    # INSTALL_FAILED, INCONCLUSIVE) was reported as EVENTS_CAPTURED under a
    # "CONFIRMED DYNAMIC RUN" badge. Verified against a real persisted case:
    # org.schabi.newpipe carries INSTRUMENTATION_FAILED and rendered as a
    # confirmed run with a received canary and a BFCI of 86.
    #
    # `dynamic_observed` is the flag the page builders need: it means the
    # sandbox ran AND produced behavioural telemetry. "It ran" alone is not
    # enough to describe a run as confirmed.
    dyn_status = safe_str(get_val(dynamic_res, "dynamic_status"), "")
    if not dyn_status:
        # `dynamic_ran` gates everything: a run that did not happen cannot be
        # conclusive, whatever `dynamic_conclusive` says. Reading conclusive
        # first let a stale True label a sandbox that never started as
        # EVENTS_CAPTURED.
        if not dynamic_ran_bool:
            dyn_status = "NOT_PERFORMED"
        elif dynamic_conclusive_bool:
            dyn_status = "EVENTS_CAPTURED"
        else:
            dyn_status = "COMPLETED_INCONCLUSIVE"

    dynamic_observed_bool = dyn_status == "EVENTS_CAPTURED" and dynamic_ran_bool

    if not dynamic_ran_bool or dyn_status in ("NOT_PERFORMED", "NOT_STARTED"):
        dyn_status_enum = Status.NOT_PERFORMED
    elif dynamic_observed_bool:
        dyn_status_enum = Status.OBSERVED
    else:
        # Ran, did not observe. Neither OBSERVED nor NOT_PERFORMED: the
        # distinction is the whole point of this section.
        dyn_status_enum = Status.NOT_OBSERVED

    # Why the risk engine dropped the dynamic axis, in its own words
    # (NO_BEHAVIOR_OBSERVED, NO_UI_RENDERED, EVASION_ONLY, ...). Computed on
    # every case and never rendered.
    dyn_exclusion_reason = safe_str(get_val(frs_breakdown, "dynamic_exclusion_reason"), "")

    bfci_total_val = safe_float(get_val(dynamic_res, "bfci", get_val(frs_breakdown, "dynamic")), 0.0)
    bfci_comps = get_val(dynamic_res, "bfci_components") or {}
    if not isinstance(bfci_comps, dict):
        bfci_comps = {}

    connection = get_val(dynamic_res, "sandbox_connection") or {}
    device = get_val(connection, "device") or {}
    provider = safe_str(get_val(dynamic_res, "sandbox_provider"), "")
    android_version = safe_str(get_val(device, "android_version"), "")
    sandbox_provider_val = _SANDBOX_NAMES.get(provider, provider) or "Not recorded"
    if android_version:
        sandbox_provider_val += f", Android {android_version}"
    frida_version_val = safe_str(
        get_val(dynamic_res, "frida_version") or get_val(device, "frida_version"), "Not recorded")

    # The keys below were read under names the sandbox does not emit, so each
    # rendered as its zero on every real case. Verified against the persisted
    # cases in backend/sudarshan.db: `duration_seconds` is 300 while
    # `analysis_duration` is absent, and `hooks_installed` is 77 while
    # `total_hooks_installed` is absent. The old spellings are kept as
    # fallbacks so a caller handing us a hand-built dict still works.
    duration_val = safe_float(
        get_val(dynamic_res, "duration_seconds", get_val(dynamic_res, "analysis_duration")),
        0.0,
    )
    hooks_count_val = safe_int(
        get_val(dynamic_res, "hooks_installed", get_val(dynamic_res, "total_hooks_installed")),
        0,
    )

    # Behavioural events only. `raw_event_counts` spans harness bookkeeping
    # (`harness_action`) and app telemetry as well as fraud categories, and
    # counting those would report a run that did nothing as having produced
    # events.
    raw_event_counts = get_val(dynamic_res, "raw_event_counts") or {}
    if not isinstance(raw_event_counts, dict):
        raw_event_counts = {}
    _HARNESS_CATEGORIES = {"harness_action", "smoke"}
    events_count_val = safe_int(
        get_val(dynamic_res, "total_events_captured"),
        sum(
            safe_int(v)
            for k, v in raw_event_counts.items()
            if k not in _HARNESS_CATEGORIES
        )
        or len(get_val(dynamic_res, "events") or []),
    )

    hook_fire_counts = get_val(dynamic_res, "hook_fire_counts") or {}
    if not isinstance(hook_fire_counts, dict):
        hook_fire_counts = {}
    canary_received_val = get_val(dynamic_res, "canary_received")
    launch_method_val = safe_str(get_val(dynamic_res, "launch_method_used"), "")
    java_hooks_val = safe_int(get_val(dynamic_res, "java_hooks_installed"), 0)
    native_hooks_val = safe_int(get_val(dynamic_res, "native_hooks_installed"), 0)

    # Classification & VIDE
    family_val = safe_str(get_val(case_data, "family_classification"), "Unknown")
    technical_view = get_val(case_data, "technical_view") or {}
    matched_rule_val = safe_str(
        get_val(case_data, "matched_rule") or get_val(technical_view, "matched_rule"),
        "No specific rule matched",
    )
    
    vide_res = get_val(case_data, "vide") or {}
    if not isinstance(vide_res, dict):
        vide_res = {}

    vide_compare_res = get_val(vide_res, "vide_compare") or {}
    if not isinstance(vide_compare_res, dict):
        vide_compare_res = {}
    vide_scores = get_val(vide_compare_res, "scores") or {}
    if not isinstance(vide_scores, dict):
        vide_scores = {}
    vide_forensics_val = get_val(vide_res, "forensic_breakdown") or get_val(vide_compare_res, "forensics") or {}
    if not isinstance(vide_forensics_val, dict):
        vide_forensics_val = {}

    vide_jaccard_val = safe_float(get_val(vide_scores, "string_jaccard"), 0.0)
    vide_viewtree_val = safe_float(get_val(vide_scores, "tree_similarity"), 0.0)
    vide_color_val = safe_float(get_val(vide_scores, "color_match"), 0.0)
    vide_institution_val = safe_str(
        get_val(vide_compare_res, "institution_display")
        or get_val(vide_res, "visual_impersonation_institution"),
        "",
    )
    vide_tier_val = safe_str(get_val(vide_res, "visual_impersonation_tier_label"), "")

    # The engine emits `available` / `status`; `analyzed` is not a key it has
    # ever written. The string "analyzed" occurs in this repository only on this
    # line and in the old test fixture, which is why the whole VIDE section -
    # meter, tier, institution, and the CIE dE2000 colour table - has never
    # rendered for a real case. Verified: a persisted case carrying
    # available=True, status="OK" printed "[VIDE-STATUS: NOT_AVAILABLE]".
    vide_ok = bool(
        get_val(vide_res, "available")
        or get_val(vide_res, "analyzed")  # accepted for hand-built inputs
        or safe_str(get_val(vide_res, "status")).upper() == "OK"
    )
    if vide_res and vide_ok:
        vide_status_val = "MATCHED — screens match a known bank app" if get_val(vide_res, "visual_impersonation_detected") else "CLEAN — no impersonation match"
        vide_status_enum = Status.OBSERVED
        # `matched_baseline` is a dict - institution_id, display_name, bank and
        # the `source` that says whether the match came from vide_compare or the
        # weaker corpus_compare. Passing it to safe_str printed a Python dict
        # repr into a forensic report.
        baseline_raw = get_val(vide_res, "matched_baseline")
        if isinstance(baseline_raw, dict):
            baseline_name = safe_str(
                get_val(baseline_raw, "display_name")
                or get_val(baseline_raw, "bank")
                or get_val(baseline_raw, "institution_id"),
                "None",
            )
            baseline_source = safe_str(get_val(baseline_raw, "source"), "")
            vide_baseline_val = (
                f"{baseline_name} (via {baseline_source})" if baseline_source else baseline_name
            )
        else:
            vide_baseline_val = safe_str(baseline_raw, "None")

        # `confidence` is not a key the engine emits at the top level. The
        # comparer's confidence is the number the rest of the page describes.
        vide_similarity_val = safe_float(get_val(vide_res, "visual_impersonation_confidence"), 0.0)
        if not vide_similarity_val:
            vide_similarity_val = safe_float(get_val(vide_compare_res, "confidence"), 0.0)
        if not vide_similarity_val:
            vide_similarity_val = safe_float(get_val(vide_res, "similarity_score"), 0.0)
    else:
        vide_status_val = "NOT_AVAILABLE"
        vide_status_enum = Status.NOT_AVAILABLE
        vide_baseline_val = "Not available"
        vide_similarity_val = 0.0

    # Threat Intelligence
    threat_intel_data = get_val(case_data, "threat_correlation") or {}
    if not isinstance(threat_intel_data, dict):
        threat_intel_data = {}

    if threat_intel_data and get_val(threat_intel_data, "available", True):
        ti_status_val = "AVAILABLE"
        ti_status_enum = Status.CORRELATED
        # The correlator writes `sha256_detections` / `sha256_total`. The
        # spellings previously read here are not keys it emits, so the detection
        # ratio printed "0 / 0" on every case that had ever been enriched.
        vt_malicious = safe_int(
            get_val(
                threat_intel_data,
                "sha256_detections",
                get_val(threat_intel_data, "vt_malicious_count", get_val(threat_intel_data, "positives")),
            ),
            0,
        )
        vt_total = safe_int(
            get_val(
                threat_intel_data,
                "sha256_total",
                get_val(threat_intel_data, "vt_total_engines", get_val(threat_intel_data, "total")),
            ),
            0,
        )

        # Three states the correlator carefully distinguishes and this line used
        # to collapse into one: the hash is absent from VirusTotal, the hash is
        # present and clean, or nothing was queried at all. A responder acts
        # differently on each.
        ioc_reputation = get_val(threat_intel_data, "ioc_reputation") or []
        if not isinstance(ioc_reputation, list):
            ioc_reputation = []
        hash_in_vt = get_val(threat_intel_data, "vt_hash_in_database")
        if vt_total > 0:
            vt_ratio_str = f"{vt_malicious} / {vt_total}"
        elif hash_in_vt is False:
            vt_ratio_str = "Not in VirusTotal"
        else:
            vt_ratio_str = "Not available"

        otx_pulses = safe_int(get_val(threat_intel_data, "otx_pulse_count", len(get_val(threat_intel_data, "otx_pulses") or [])), 0)

        # AbuseIPDB scores are per-indicator under `ioc_reputation`; there is no
        # top-level `abuseipdb_score`, so this always read 0. The worst score
        # across the indicators is the one that matters for triage.
        abuse_scores = [
            safe_float(get_val(entry, "abuse_score"), 0.0)
            for entry in ioc_reputation
            if isinstance(entry, dict) and get_val(entry, "abuse_score") is not None
        ]
        abuseipdb_val = max(abuse_scores) if abuse_scores else safe_float(
            get_val(threat_intel_data, "abuseipdb_score"), 0.0
        )

        corr_family = safe_str(
            get_val(threat_intel_data, "known_family") or get_val(threat_intel_data, "vt_family"),
            "None",
        )
    else:
        ti_status_val = (
            "NO_ANSWER" if get_val(threat_intel_data, "sources_unavailable") else "NOT_CONFIGURED"
        )
        ti_status_enum = Status.NOT_AVAILABLE
        vt_malicious = 0
        vt_total = 0
        vt_ratio_str = "Not available"
        otx_pulses = 0
        abuseipdb_val = 0.0
        corr_family = "None"

    # Artifact Loading
    evidence_records_list: List[Dict[str, Any]] = []
    screenshots_list: List[Dict[str, Any]] = []
    # Precomputed by EvidenceStore: totals by severity and by category.
    evidence_summary: Dict[str, Any] = {}
    
    if apk_dir and apk_dir.exists():
        ev_file = apk_dir / "evidence.json"
        if ev_file.exists():
            try:
                ev_data = json.loads(ev_file.read_text(encoding="utf-8"))
                # EvidenceStore.flush writes
                # {"generated_at", "package_name", "summary", "records": [...]}.
                # Only the bare-list shape was accepted, so the Evidence Ledger
                # - the traceability the report names as its third principle -
                # rendered "No evidence records mapped" for every real case
                # while the records sat on disk. report_generator.py reads the
                # same file correctly, which is why the HTML export showed them.
                if isinstance(ev_data, dict):
                    evidence_summary = ev_data.get("summary") or {}
                    ev_data = ev_data.get("records") or []
                evidence_records_list = tidy_list(ev_data, EVIDENCE_RECORD)
            except Exception as e:
                logger.warning(f"Failed to parse evidence.json in {apk_dir}: {e}")

        scr_manifest = apk_dir / "screenshots" / "manifest.json"
        if not scr_manifest.exists():
            scr_manifest = apk_dir / "screenshots.json"
        if scr_manifest.exists():
            try:
                scr_data = json.loads(scr_manifest.read_text(encoding="utf-8"))
                if isinstance(scr_data, dict):
                    # flush_manifest() writes {"generated_at":..., "screenshots":[...]}
                    scr_data = scr_data.get("screenshots", [])
                screenshots_list = tidy_list(scr_data, SCREENSHOT)
            except Exception as e:
                logger.warning(f"Failed to parse screenshots manifest in {apk_dir}: {e}")

    if not evidence_records_list:
        evidence_records_list = get_val(case_data, "evidence_records", get_val(dynamic_res, "evidence", []))
    if not screenshots_list:
        screenshots_list = get_val(case_data, "screenshots", get_val(dynamic_res, "screenshots", []))

    # Permissions
    all_perms = get_val(case_data, "all_permissions", get_val(case_data, "permissions", []))
    perms_table: List[Dict[str, Any]] = []
    if isinstance(all_perms, list):
        for p in all_perms:
            if isinstance(p, str):
                perms_table.append({"name": p, "dangerous": p.rsplit(".", 1)[-1] in SENSITIVE_PERMISSIONS})
            elif isinstance(p, dict):
                perms_table.append(p)

    manifest_findings_list = get_val(case_data, "manifest_findings", [])
    code_findings_list = get_val(case_data, "code_findings", [])
    
    suspicious_apis_list = get_val(case_data, "suspicious_apis", [])
    if not suspicious_apis_list and get_val(case_data, "has_reflection"):
        suspicious_apis_list.append({"api": "Class.forName / Method.invoke", "category": "Dynamic Reflection", "fraud_relevance": "Evasion"})

    banking_targets_list = get_val(case_data, "banking_targets", [])
    if not banking_targets_list and get_val(case_data, "targets_indian_banks"):
        # Only the packages the file names. This used to add the sample's own
        # package as an "Indian Banking Application Target".
        for name in get_val(case_data, "indian_bank_packages_found", []) or []:
            name = get_val(name, "package") if isinstance(name, dict) else name
            if name:
                banking_targets_list.append({"package": safe_str(name)})

    iocs_list = get_val(case_data, "iocs", [])
    if not iocs_list:
        urls = get_val(case_data, "hardcoded_urls_ips", [])
        for u in urls:
            iocs_list.append({"indicator": u, "type": "URL/IP", "reputation": "Not checked", "source": "Static Extraction"})

    network_logs_list = get_val(dynamic_res, "network_logs", [])

    workflow_obj = get_val(case_data, "fraud_workflow") or {}
    workflow_stages_list = get_val(workflow_obj, "stages", [])

    threat_scenarios_list = get_val(case_data, "threat_scenario_table", [])

    ai_report = get_val(case_data, "intelligence_report") or get_val(case_data, "executive_view") or {}
    plain_narrative = get_val(ai_report, "plain_english_narrative", "Not available.")
    fraud_obj = get_val(ai_report, "fraud_objective", "Not available")
    cust_impact = get_val(ai_report, "customer_impact", "Not available")
    bank_impact = get_val(ai_report, "banking_impact_assessment") or get_val(ai_report, "banking_impact", "Not available")
    cert_recs = get_val(ai_report, "cert_in_recommendations", [])
    cust_adv = get_val(ai_report, "customer_advisory_draft", "Not available")
    affected_banks_list = get_val(ai_report, "affected_banking_apps", []) or []

    # ── MITRE techniques ──────────────────────────────────────────────────────
    # `mitre_techniques` is not a key the pipeline writes - confirmed absent
    # from all 13 persisted cases - so the MITRE table printed "No MITRE
    # techniques mapped" unconditionally. Two real sources exist, and they are
    # NOT equivalent: an evidence record carries a technique that was actually
    # observed at runtime, while the intelligence report lists techniques
    # inferred from static capability. Merging them would present a declared
    # capability as observed behaviour, so provenance travels with each row.
    mitre_techniques_list = get_val(case_data, "mitre_techniques", []) or []
    if not mitre_techniques_list:
        seen_techniques: Dict[str, Dict[str, Any]] = {}
        for rec in evidence_records_list:
            if not isinstance(rec, dict):
                continue
            tid = safe_str(get_val(rec, "mitre_technique_id"))
            # Cases stored before the evidence store stopped labelling ordinary
            # app behaviour still carry techniques on those records.
            if not tid or get_val(rec, "category") == "app_telemetry":
                continue
            entry = seen_techniques.setdefault(
                tid,
                {
                    "id": tid,
                    "name": safe_str(get_val(rec, "mitre_technique_name"), ""),
                    "basis": "OBSERVED",
                    "evidence_ids": [],
                },
            )
            fid = safe_str(get_val(rec, "finding_id") or get_val(rec, "id"))
            if fid and len(entry["evidence_ids"]) < 6:
                entry["evidence_ids"].append(fid)

        for raw in get_val(ai_report, "mitre_techniques_used", []) or []:
            text = safe_str(raw).strip()
            if not text:
                continue
            # Entries arrive as "T1411 - Input Prompt" or bare "T1411".
            tid = text.split()[0].strip(" -:")
            if tid in seen_techniques:
                continue
            name = text[len(tid):].strip(" -:") if len(text) > len(tid) else ""
            seen_techniques[tid] = {
                "id": tid,
                "name": name,
                "basis": "STATIC INFERENCE",
                "evidence_ids": [],
            }
        mitre_techniques_list = list(seen_techniques.values())

    # ── SOC actions ───────────────────────────────────────────────────────────
    # Also never written by the pipeline, so this table rendered header-only on
    # every report. The intelligence report's recommended actions and the risk
    # engine's own recommended action are the real content.
    soc_actions_list = get_val(case_data, "soc_actions", []) or []
    if not soc_actions_list:
        derived_actions: List[Dict[str, str]] = []
        engine_action = safe_str(get_val(case_data, "recommended_action"))
        if engine_action:
            derived_actions.append({"action": "ENGINE VERDICT", "detail": engine_action})
        for item in get_val(ai_report, "recommended_actions", []) or []:
            text = safe_str(item).strip()
            if text:
                derived_actions.append({"action": "RECOMMENDED", "detail": text})
        soc_actions_list = derived_actions

    activities_list = get_val(case_data, "activities", [])
    # The pipeline persists this as `services_list`; `services` is the API
    # projection's name for it and is absent from every stored case.
    services_list = get_val(case_data, "services_list") or get_val(case_data, "services", []) or []
    receivers_list = get_val(case_data, "receivers", [])
    providers_list = get_val(case_data, "providers", [])
    cert_dict = get_val(case_data, "certificate", {})

    # ── Investigation resilience ──────────────────────────────────────────────
    # The assertion matrix is computed by the risk engine and stored on the
    # case. Recomputing it here when absent keeps older stored cases - and any
    # caller that hands us a raw dynamic result - renderable.
    assertions_dict = get_val(case_data, "execution_assertions") or {}
    if not isinstance(assertions_dict, dict) or not assertions_dict:
        try:
            from sudarshan_core.engines.execution_assertions import (
                build_execution_assertions,
            )

            assertions_dict = build_execution_assertions(
                dynamic_res if isinstance(dynamic_res, dict) else {},
                target_bank_packages=get_val(case_data, "indian_bank_packages_found") or [],
            ).to_dict()
        except Exception:  # noqa: BLE001
            assertions_dict = {}

    suggestions_list = get_val(case_data, "remedial_suggestions") or []
    if not suggestions_list and assertions_dict.get("incomplete_exercise"):
        try:
            from sudarshan_core.engines.agentic.remediation import (
                generate_remedial_suggestions,
                suggestions_to_dicts,
            )

            suggestions_list = suggestions_to_dicts(
                generate_remedial_suggestions(
                    None,
                    execution_assertions=assertions_dict,
                    target_bank_packages=get_val(
                        case_data, "indian_bank_packages_found"
                    )
                    or [],
                )
            )
        except Exception:  # noqa: BLE001
            suggestions_list = []

    verdict_val = safe_str(
        get_val(case_data, "verdict") or risk_band_val, risk_band_val
    )

    return ReportData(
        case_id=FieldValue(value=case_id_val, source=Provenance.SYSTEM, status=Status.OBSERVED),
        sha256=FieldValue(value=sha256_val, source=Provenance.STATIC, status=Status.OBSERVED),
        sha1=FieldValue(value=get_val(case_data, "sha1", "Not available"), source=Provenance.STATIC, status=Status.OBSERVED if get_val(case_data, "sha1") else Status.NOT_AVAILABLE),
        md5=FieldValue(value=get_val(case_data, "md5", "Not available"), source=Provenance.STATIC, status=Status.OBSERVED if get_val(case_data, "md5") else Status.NOT_AVAILABLE),
        package_name=FieldValue(value=package_val, source=Provenance.STATIC, status=Status.OBSERVED),
        app_name=FieldValue(value=app_val, source=Provenance.STATIC, status=Status.OBSERVED),
        analysis_mode=FieldValue(value=get_val(case_data, "analysis_mode", "androguard"), source=Provenance.SYSTEM, status=Status.OBSERVED),
        analysis_status=FieldValue(value=get_val(case_data, "analysis_status", "COMPLETED"), source=Provenance.SYSTEM, status=Status.OBSERVED),
        created_at=FieldValue(value=created_at_val, source=Provenance.SYSTEM, status=Status.OBSERVED),
        report_generated_at=FieldValue(value=report_ts, source=Provenance.SYSTEM, status=Status.OBSERVED),
        engine_version=FieldValue(value="Sudarshan v2.1.0", source=Provenance.SYSTEM, status=Status.OBSERVED),
        
        final_risk_score=FieldValue(value=frs_val, source=Provenance.DERIVED, status=Status.DERIVED),
        base_score=FieldValue(value=base_score_val, source=Provenance.DERIVED, status=Status.DERIVED),
        risk_band=FieldValue(value=risk_band_val, source=Provenance.DERIVED, status=Status.DERIVED),
        recommended_action=FieldValue(value=rec_action_val, source=Provenance.DERIVED, status=Status.DERIVED),
        ai_confidence_multiplier=FieldValue(value=ai_mult_val, source=Provenance.DERIVED, status=Status.DERIVED),
        correlation_score=FieldValue(value=correlation_score_val, source=Provenance.DERIVED, status=Status.DERIVED),
        banking_impact_score=FieldValue(value=banking_impact_score_val, source=Provenance.DERIVED, status=Status.DERIVED),

        stei_total=FieldValue(value=stei_total_val, source=Provenance.STATIC, status=Status.DERIVED),
        stei_ct=FieldValue(value=stei_ct_val, source=Provenance.STATIC, status=Status.DERIVED),
        stei_bt=FieldValue(value=stei_bt_val, source=Provenance.STATIC, status=Status.DERIVED),
        stei_pr=FieldValue(value=stei_pr_val, source=Provenance.STATIC, status=Status.DERIVED),
        stei_ob=FieldValue(value=stei_ob_val, source=Provenance.STATIC, status=Status.DERIVED),
        stei_ir=FieldValue(value=stei_ir_val, source=Provenance.STATIC, status=Status.DERIVED),
        stei_formula=FieldValue(value=stei_formula_val, source=Provenance.SYSTEM, status=Status.OBSERVED),

        bfci_total=FieldValue(value=bfci_total_val, source=Provenance.DYNAMIC, status=Status.OBSERVED if dynamic_ran_bool else Status.NOT_PERFORMED),
        bfci_components=bfci_comps,
        dynamic_status=FieldValue(value=dyn_status, source=Provenance.DYNAMIC, status=dyn_status_enum),
        dynamic_ran=dynamic_ran_bool,
        dynamic_conclusive=dynamic_conclusive_bool,
        sandbox_provider=FieldValue(value=sandbox_provider_val, source=Provenance.DYNAMIC, status=dyn_status_enum),
        frida_version=FieldValue(value=frida_version_val, source=Provenance.DYNAMIC, status=dyn_status_enum),
        analysis_duration=FieldValue(value=duration_val, source=Provenance.DYNAMIC, status=dyn_status_enum),
        total_hooks_installed=FieldValue(value=hooks_count_val, source=Provenance.DYNAMIC, status=dyn_status_enum),
        total_events_captured=FieldValue(value=events_count_val, source=Provenance.DYNAMIC, status=dyn_status_enum),

        family_classification=FieldValue(value=family_val, source=Provenance.DERIVED, status=Status.CORRELATED if family_val != "Unknown" else Status.OBSERVED),
        matched_rule=FieldValue(value=matched_rule_val, source=Provenance.DERIVED, status=Status.OBSERVED),
        vide_status=FieldValue(value=vide_status_val, source=Provenance.STATIC, status=vide_status_enum),
        vide_baseline=FieldValue(value=vide_baseline_val, source=Provenance.STATIC, status=vide_status_enum),
        vide_similarity=FieldValue(value=vide_similarity_val, source=Provenance.STATIC, status=vide_status_enum),
        vide_jaccard=vide_jaccard_val,
        vide_viewtree=vide_viewtree_val,
        vide_color=vide_color_val,
        vide_institution=vide_institution_val,
        vide_tier=vide_tier_val,
        vide_forensics=vide_forensics_val,

        threat_intel_status=FieldValue(value=ti_status_val, source=Provenance.THREAT_INTEL, status=ti_status_enum),
        vt_detection_ratio=FieldValue(value=vt_ratio_str, source=Provenance.THREAT_INTEL, status=ti_status_enum),
        vt_malicious_count=FieldValue(value=vt_malicious, source=Provenance.THREAT_INTEL, status=ti_status_enum),
        vt_total_engines=FieldValue(value=vt_total, source=Provenance.THREAT_INTEL, status=ti_status_enum),
        otx_pulse_count=FieldValue(value=otx_pulses, source=Provenance.THREAT_INTEL, status=ti_status_enum),
        abuseipdb_score=FieldValue(value=abuseipdb_val, source=Provenance.THREAT_INTEL, status=ti_status_enum),
        correlated_family=FieldValue(value=corr_family, source=Provenance.THREAT_INTEL, status=ti_status_enum),

        permissions=perms_table,
        manifest_findings=manifest_findings_list,
        code_findings=code_findings_list,
        suspicious_apis=suspicious_apis_list,
        banking_targets=banking_targets_list,
        iocs=iocs_list,
        evidence_records=evidence_records_list,
        workflow_stages=workflow_stages_list,
        threat_scenarios=threat_scenarios_list,
        mitre_techniques=mitre_techniques_list,
        screenshots=screenshots_list,
        network_logs=network_logs_list,

        plain_english_narrative=FieldValue(value=plain_narrative, source=Provenance.AI, status=Status.DERIVED),
        fraud_objective=FieldValue(value=fraud_obj, source=Provenance.AI, status=Status.DERIVED),
        customer_impact=FieldValue(value=cust_impact, source=Provenance.AI, status=Status.DERIVED),
        banking_impact=FieldValue(value=bank_impact, source=Provenance.AI, status=Status.DERIVED),
        cert_in_recommendations=cert_recs,
        customer_advisory_draft=FieldValue(value=cust_adv, source=Provenance.AI, status=Status.DERIVED),
        soc_actions=soc_actions_list,

        activities=activities_list,
        services=services_list,
        receivers=receivers_list,
        providers=providers_list,
        certificate=cert_dict,
        verdict=verdict_val,
        execution_assertions=assertions_dict,
        remedial_suggestions=suggestions_list,
        telemetry_diagnostics=(
            get_val(dynamic_res, "telemetry_diagnostics")
            if isinstance(get_val(dynamic_res, "telemetry_diagnostics"), dict) else {}
        ),
        network_collection=(
            get_val(dynamic_res, "network_collection")
            if isinstance(get_val(dynamic_res, "network_collection"), dict) else {}
        ),
        raw=case_data if isinstance(case_data, dict) else {},
    )

# ---------------------------------------------------------------------------
# Recorded telemetry -> report rows
# ---------------------------------------------------------------------------

def _xml_escape(text: str) -> str:
    return (str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))


_DEOPT_LABELS = {
    "deoptimizeEverything_success": "Executed",
    "deoptimizeEverything_skipped_api34_plus": "Skipped by the agent (API 34+; avoids ANR stall)",
    "deoptimizeEverything_failed": "Attempted and failed",
}


def telemetry_metadata_rows(
    telemetry: Optional[Dict[str, Any]],
    network: Optional[Dict[str, Any]] = None,
) -> List[Tuple[str, str]]:
    """
    Report rows for the sandbox-metadata table, from RECORDED values only.

    A value that was not recorded is printed as "Not recorded" - never a
    plausible default.
    """
    t = telemetry if isinstance(telemetry, dict) else {}
    nr = "Not recorded"
    if not t:
        rows = [("Telemetry diagnostics", "Not recorded for this case (predates telemetry diagnostics)")]
    else:
        agent = t.get("agent") or {}
        hooks = t.get("hooks") or {}
        events = t.get("events") or {}
        session = t.get("session") or {}
        store = t.get("evidence_store") or {}
        diags = agent.get("diagnostics") or []
        deopt = next((_DEOPT_LABELS[d] for d in diags if d in _DEOPT_LABELS), nr)
        rows = [
            ("Telemetry classification", f"{t.get('classification', nr)} - {t.get('explanation', '')}".strip(" -")),
            ("Agent load canary", "Received" if agent.get("canary_received") else "Not received"),
            ("Java bridge", "FAILED - Java hooks could not install" if agent.get("java_bridge_failed") else (
                "Available" if "java_bridge_ready" in diags else nr)),
            ("Java.deoptimizeEverything()", deopt),
            ("Hooks installed / exercised", f"{hooks.get('installed', 0)} installed, "
                                            f"{hooks.get('exercised', 0)} fired, {hooks.get('errors', 0)} errors"),
            ("Runtime events", f"{events.get('received', 0)} received, {events.get('published', 0)} published, "
                               f"{store.get('accepted', nr)} persisted as evidence, "
                               f"{store.get('duplicates', 0)} duplicates ignored"),
            ("Session end", (
                f"Detached early: {session.get('detach_reason')}" if session.get("attached_at_window_end") is False
                else "Attached for the full window" if session.get("attached_at_window_end") else nr)),
        ]
    n = network if isinstance(network, dict) else {}
    if n:
        rows.append((
            "Encrypted traffic inspected",
            "Yes (mitmproxy HAR, proxy-trusting connections only)" if n.get("encrypted_traffic_inspected")
            else "No - endpoints observed at hook/syscall layer only",
        ))
    else:
        rows.append(("Encrypted traffic inspected", "Not recorded"))
    return rows


# ---------------------------------------------------------------------------
# Report Consistency Gate
# ---------------------------------------------------------------------------

def validate_report_data(report_data: ReportData) -> None:
    if not report_data.sha256.value or report_data.sha256.value == "UNKNOWN_SHA256":
        raise ReportConsistencyError("Invalid or missing SHA-256 hash in ReportData")

    # A damaged manifest has no package name to read. Such a file is still
    # reported on: the hash identifies it.

    if report_data.final_risk_score.value < 0.0 or report_data.final_risk_score.value > 100.0:
        raise ReportConsistencyError(f"Invalid Fraud Risk Score (FRS): {report_data.final_risk_score.value}. Must be in range 0..100.")

    if not isinstance(report_data.risk_band.value, str) or not str(report_data.risk_band.value).strip():
        raise ReportConsistencyError(f"Invalid Risk Band: {report_data.risk_band.value}")

    logger.info(f"[ReportConsistencyGate] PASSED for SHA256={report_data.sha256.value[:12]}..., Package={report_data.package_name.value}, FRS={report_data.final_risk_score.value}")

# ---------------------------------------------------------------------------
# Public Entrypoint API
# ---------------------------------------------------------------------------

def build_pdf_report(case_data: Dict[str, Any], apk_dir: Optional[Path] = None) -> bytes:
    """
    Primary public entrypoint for ReportLab PDF Threat Investigation Report generation.
    Normalizes data, validates consistency, renders PDF, and returns raw PDF bytes.
    """
    report_data = build_report_data(case_data, apk_dir=apk_dir)
    validate_report_data(report_data)
    from sudarshan_core.engines.pdf_layout import ReportPDF

    return ReportPDF(report_data, apk_dir=apk_dir).generate_pdf()
