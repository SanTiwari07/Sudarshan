"""
Give a report the shape its readers expect.

A stored report is not always what the current engine writes. It may come from
an older version, from MobSF or a language model that left a field null, or from
an app that put something odd in its own manifest. Each exporter read the fields
directly, so one null number (`float(None)`) or one text where a list belongs
turned the whole report into a server error, and the analyst got nothing.

`tidy_report` checks every field the exporters read against the types below. A
value of the wrong type is left out, so the exporter shows what it shows for a
field that was never recorded. Fields that are not listed pass through as they
are. The report given is not changed.
"""

from __future__ import annotations

import math
import re
from typing import Any, Dict

NUM, TEXT, ANY = "number", "text", "any"


def _texts(*names: str) -> Dict[str, Any]:
    return {name: TEXT for name in names}


def _numbers(*names: str) -> Dict[str, Any]:
    return {name: NUM for name in names}


def _lists(*names: str) -> Dict[str, Any]:
    return {name: [TEXT] for name in names}


EVIDENCE_RECORD: Dict[str, Any] = {
    **_texts(
        "finding_id", "api", "description", "human_description", "severity", "category",
        "mitre_technique_id", "mitreId",
    ),
    "timestamp": ANY,
}

SCREENSHOT: Dict[str, Any] = {
    **_texts(
        "screenshot_id", "label", "title", "filename", "report_path", "path", "reason", "quality",
        "activity", "source", "stage", "foreground_package", "investigative_claim",
    ),
    "timestamp_ms": NUM,
}

_CRASH = _texts("crash_type", "summary", "confidence", "severity")
_INVESTIGATION = {"transitions": [{**_texts("from", "to", "reason"), "elapsed_seconds": NUM}]}
_PERMISSIONS = {
    "profile": {**_texts("category", "confidence"), "signals": [TEXT]},
    "records": [_texts("permission", "severity", "classification")],
}

_NARRATIVE: Dict[str, Any] = {
    **_texts(
        "plain_english_narrative", "fraud_objective", "customer_impact", "banking_impact",
        "banking_impact_assessment", "customer_advisory_draft",
    ),
    **_lists(
        "affected_banking_apps", "mitre_techniques_used", "cert_in_recommendations",
        "recommended_actions",
    ),
}

_DYNAMIC: Dict[str, Any] = {
    **_texts("dynamic_status", "sandbox_provider", "frida_version", "android_version"),
    **_numbers("analysis_duration", "total_hooks_installed", "total_events_captured", "bfci"),
    "coverage_metrics": _numbers(
        "total_screens_discovered", "unique_screens_visited", "exploration_coverage_percent",
        "nodes_interacted", "loops_detected_and_broken", "permissions_granted",
    ),
    "network_logs": [{}],
    "attack_timeline": [{}],
    "anti_analysis_events": [(_texts("technique", "description"), TEXT)],
    "screenshots": [(SCREENSHOT, TEXT)],
    "crashes": [_CRASH],
    "investigation": _INVESTIGATION,
    "permission_findings": _PERMISSIONS,
}

_VIDE: Dict[str, Any] = {
    **_texts(
        "status", "visual_impersonation_institution", "institution", "institution_display",
        "visual_impersonation_tier_label", "tier_label",
    ),
    **_numbers("visual_impersonation_confidence", "confidence"),
    "forensic_breakdown": {
        "ui_text": {"score": NUM, "matched_strings": [TEXT]},
        "view_hierarchy": {"score": NUM},
        "color_scheme": {
            "score": NUM,
            "matches": [{**_texts("baseline_hex", "suspect_hex", "verdict"), "delta_e": NUM}],
        },
    },
}

REPORT: Dict[str, Any] = {
    **_texts(
        "case_id", "job_id", "sha256", "sha1", "md5", "package_name", "app_name", "version_name",
        "apk_size", "analysis_mode", "created_at", "risk_band", "verdict", "recommended_action",
        "family_classification", "matched_rule",
    ),
    **_numbers(
        "final_risk_score", "base_score", "confidence", "ai_confidence_multiplier",
        "obfuscation_score",
    ),
    **_lists(
        "all_permissions", "dangerous_permissions", "hardcoded_urls_ips", "hardcoded_secrets",
        "suspicious_strings", "activities", "services", "services_list", "receivers",
        "dangerous_apis_found", "dangerous_apis_found_raw", "indian_bank_packages_found",
        "concealment_evidence",
    ),
    "domains": {},
    "certificate": _texts("subject", "issuer", "not_before", "not_after"),
    "manifest_findings": [_texts("severity", "title", "description", "component")],
    "code_findings": [_texts("severity", "title", "description")],
    "jadx_enrichment": {"signature_matches": [ANY], "findings": [ANY]},
    "analysis_completeness": {},
    "frs_breakdown": {
        **_numbers("stei", "dynamic", "correlation", "banking_impact", "vide"),
        "formula_used": TEXT,
        "stei_axes": {"*": NUM},
        "axes_used": {"*": NUM},
        "stei_axes_excluded": [TEXT],
        "axes_excluded": [TEXT],
        "dynamic_coverage": {"coverage_narrative": TEXT, "limitations": [TEXT]},
    },
    "dynamic_analysis": _DYNAMIC,
    "dynamic_result": _DYNAMIC,
    "screenshots": [(SCREENSHOT, TEXT)],
    "crashes": [_CRASH],
    "investigation": _INVESTIGATION,
    "permission_findings": _PERMISSIONS,
    "threat_correlation": {
        **_texts("known_family", "campaign"),
        **_numbers(
            "sha256_detections", "sha256_total", "vt_detection_ratio", "vt_malicious_count",
            "vt_total_engines", "otx_pulse_count", "abuseipdb_score", "threat_score",
        ),
        **_lists("vt_malicious_vendors", "sources_queried", "sources_unavailable"),
        "ioc_reputation": [_texts("indicator", "type", "reputation", "source")],
    },
    "vide": _VIDE,
    "vide_result": _VIDE,
    "vide_analysis": _VIDE,
    "intelligence_report": _NARRATIVE,
    "executive_view": _NARRATIVE,
    "risk_explanation": {},
    "threat_scenario_table": [
        {
            **_texts(
                "indicator", "threat_scenario", "overlay_risk", "credential_theft_risk", "c2_risk",
            ),
            "confidence": NUM,
        }
    ],
    "evidence_records": [EVIDENCE_RECORD],
    "fraud_workflow": {
        "stages": [
            {
                **_texts("label", "stage_name", "detail", "technique_id", "description"),
                "confidence": NUM,
                "evidence_ids": [TEXT],
            }
        ],
        "sequence_label": TEXT,
        "chain_confidence": NUM,
    },
    "execution_assertions": {
        **_numbers("fired_count", "total_count"),
        "assertions": [_texts("label", "remediation")],
    },
    "remedial_suggestions": [_texts("title", "rationale", "threat_context")],
}

_DROP = object()


def tidy(value: Any, shape: Any) -> Any:
    """`value` as `shape` describes it, or `_DROP` when it cannot be that."""
    if hasattr(value, "model_dump"):
        value = value.model_dump()
    if isinstance(shape, tuple):
        for option in shape:
            kept = tidy(value, option)
            if kept is not _DROP:
                return kept
        return _DROP
    if shape == ANY:
        return _DROP if value is None else value
    if shape == NUM:
        if isinstance(value, bool):
            return _DROP
        try:
            number = float(value)
        except (TypeError, ValueError, OverflowError):
            return _DROP
        if not math.isfinite(number):
            return _DROP
        return value if isinstance(value, (int, float)) else number
    if shape == TEXT:
        if isinstance(value, str):
            return value
        if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value):
            return str(value)
        return _DROP
    if isinstance(shape, list):
        if not isinstance(value, (list, tuple, set)):
            return _DROP
        kept = (tidy(item, shape[0]) for item in value)
        return [item for item in kept if item is not _DROP and item != ""]
    if not isinstance(value, dict):
        return _DROP
    every = shape.get("*")
    out: Dict[Any, Any] = {}
    for key, item in value.items():
        wanted = every or shape.get(key)
        if wanted is None:
            out[key] = item
            continue
        kept_item = tidy(item, wanted)
        if kept_item is not _DROP:
            out[key] = kept_item
    return out


def tidy_report(report: Any) -> Dict[str, Any]:
    """A copy of `report` whose known fields all have the types they should."""
    kept = tidy(report, REPORT)
    return kept if isinstance(kept, dict) else {}


def tidy_list(value: Any, shape: Any) -> list:
    """`value` as a list of `shape`, empty when it is no list at all."""
    kept = tidy(value, [shape])
    return kept if isinstance(kept, list) else []


_TECHNIQUE = re.compile(r"\bT\d{4}(?:\.\d{3})?(?![\w.]*\d)")
_COLOUR = re.compile(r"#[0-9A-Fa-f]{6}")


def technique_id(text: Any) -> str:
    """The ATT&CK technique a label starts with ("T1417.001 - Input Capture"), or ""."""
    found = _TECHNIQUE.match(str(text or "").strip())
    return found.group(0) if found else ""


def technique_url(technique: str) -> str:
    return f"https://attack.mitre.org/techniques/{technique.replace('.', '/')}/"


def colour(value: Any) -> str:
    """A #RRGGBB colour that is safe inside a style attribute, or ""."""
    return value if isinstance(value, str) and _COLOUR.fullmatch(value) else ""


def one_line(value: Any) -> str:
    """Text with nothing in it that can start a new line or hide the rest of one."""
    return "".join(ch if ch.isprintable() else " " for ch in str(value)).strip()
