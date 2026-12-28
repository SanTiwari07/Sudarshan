# backend/app/routes/intelligence.py
"""
Sudarshan Threat Intelligence API
===================================
Provides a comprehensive Threat Intelligence endpoint:
  GET /api/v1/intelligence/{sha256}

Integrates live threat correlation (VirusTotal, AlienVault OTX, AbuseIPDB),
deterministic malware family classification, comprehensive IOC extraction,
analysis mode detection (dynamic vs static), timeline reconstruction,
and AI-grounded threat summary.
"""

import logging
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends
from pydantic import BaseModel

from app.auth.auth import require_analyst
from sudarshan_core.engines.classification_engine import classify_family
from sudarshan_core.engines.risk_engine import _coerce_score, _text_list
from sudarshan_core.models.schemas import StaticAnalysisFlags
from sudarshan_core.services.threat_correlator import (
    correlate, _get_vt_key, _get_otx_key, _get_abuseipdb_key, extract_dynamic_urls,
    keep_earlier_answers,
)
from app.services.case_intel_enrichment import should_recorrelate_threat_intel

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/intelligence", tags=["Threat Intelligence"])

# In-memory report cache imported from report.py if populated
def _get_cached_report_ref(sha256: str) -> Optional[Any]:
    from app.routes.report import get_cached_report
    return get_cached_report(sha256)


# ─── Data Models ─────────────────────────────────────────────────────────────

class SourceStatus(BaseModel):
    name: str
    status: str  # "active" | "missing_key" | "error" | "no_match"
    message: str


class VirusTotalDetail(BaseModel):
    available: bool = False
    malicious: int = 0
    total: int = 0
    ratio: float = 0.0
    permalink: str = ""
    vendors: List[str] = []
    reputation: int = 0
    suggested_label: Optional[str] = None


class AlienVaultDetail(BaseModel):
    available: bool = False
    pulse_count: int = 0
    campaign: str = "None"
    pulses: List[Dict[str, Any]] = []


class AbuseIPDBDetail(BaseModel):
    available: bool = False
    confidence: int = 0
    reports: int = 0


class IOCItem(BaseModel):
    type: str  # "URL" | "Domain" | "IP" | "Certificate" | "SHA256" | "Package" | "Telegram Bot" | "Firebase URL"
    value: str
    severity: str  # "Critical" | "High" | "Medium" | "Low" | "Info"
    source: str  # "Static" | "Dynamic" | "Network" | "MobSF" | "Frida"
    reputation: str = "unknown"  # "malicious" | "suspicious" | "clean" | "unknown"


class TimelineStep(BaseModel):
    step: str
    status: str  # "completed" | "skipped" | "in_progress" | "failed"
    timestamp: str
    detail: str


class IntelligenceResponse(BaseModel):
    available: bool
    mode: str  # "dynamic" | "static"
    sha256: str
    package_name: str
    app_name: str
    threat_score: float
    malware_family: str
    family_rule_matched: str
    campaign: str
    confidence: float
    risk_band: str
    sources: List[str]
    sources_status: List[SourceStatus]
    virus_total: VirusTotalDetail
    alienvault: AlienVaultDetail
    abuseipdb: AbuseIPDBDetail
    iocs: List[IOCItem]
    timeline: List[TimelineStep]
    ai_summary: str


# ─── Helper Functions ────────────────────────────────────────────────────────

_IPV4 = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")


def _listed(value: Any) -> List[Any]:
    return value if isinstance(value, list) else []


def _extract_all_iocs(report: Dict[str, Any]) -> List[IOCItem]:
    """Gather unique IOCs from static, dynamic, network, and correlator outputs."""
    items: Dict[str, IOCItem] = {}
    ranks = {"malicious": 3, "suspicious": 2, "clean": 1}

    def _add(type_: str, val: Any, sev: str, src: str, rep: str = "unknown"):
        if not isinstance(val, str) or not val:
            return
        known = items.get(val)
        if known is None:
            items[val] = IOCItem(type=type_, value=val, severity=sev, source=src, reputation=rep)
        elif ranks.get(rep, 0) > ranks.get(known.reputation, 0):
            # Found in the file first, and then looked up: say what is known now.
            known.severity, known.reputation = sev, rep
            if src not in known.source:
                known.source = f"{known.source}, {src}"

    # 1. SHA256 & Package
    sha = report.get("sha256", "")
    pkg = report.get("package_name", "")
    if sha:
        _add("SHA256", sha, "Info", "Static", "unknown")
    if pkg:
        _add("Package", pkg, "Medium" if report.get("targets_indian_banks") else "Info", "Androguard", "suspicious" if report.get("targets_indian_banks") else "unknown")

    # 2. Hardcoded URLs/IPs
    for u in _text_list(report.get("hardcoded_urls_ips")):
        if u.startswith("http://") or u.startswith("https://"):
            # Found in the file, not looked up: no reputation is known yet.
            if "telegram.org" in u or "api.telegram.org" in u:
                _add("Telegram Bot", u, "High", "Static", "suspicious")
            elif "firebaseio.com" in u or "firebasestorage" in u:
                _add("Firebase URL", u, "Medium", "Static", "unknown")
            else:
                _add("URL", u, "Medium", "Static", "unknown")
        elif _IPV4.match(u):
            _add("IP", u, "Medium", "Static", "unknown")
        else:
            _add("Domain", u, "Medium", "Static", "unknown")

    # 3. Dynamic Frida & Net Ingest IOCs
    dyn = report.get("dynamic_result") or {}
    if isinstance(dyn, dict):
        for flow in _listed(dyn.get("network_flows")):
            if isinstance(flow, dict):
                dst = str(flow.get("dst_ip") or flow.get("host") or "")
                if dst:
                    _add("IP" if _IPV4.match(dst) else "Domain", dst, "Medium", "Network (mitmproxy)", "unknown")

        for h in _listed(dyn.get("hook_events")):
            if isinstance(h, dict) and "http" in str(h.get("data", "")).lower():
                _add("URL", str(h.get("data")), "High", "Frida Dynamic", "suspicious")

    # 4. MobSF Domains & Secrets
    mobsf_domains = report.get("domains", {})
    if isinstance(mobsf_domains, dict):
        for dom in mobsf_domains.keys():
            _add("Domain", dom, "Medium", "MobSF Static", "suspicious")

    # 5. Threat Correlation Reputations
    tc = report.get("threat_correlation") or {}
    if isinstance(tc, dict):
        severity = {"malicious": "Critical", "suspicious": "High"}
        for ioc in _listed(tc.get("ioc_reputation")):
            if isinstance(ioc, dict):
                reputation = str(ioc.get("reputation") or "unknown")
                _add(
                    str(ioc.get("type") or "Indicator"),
                    ioc.get("indicator"),
                    severity.get(reputation, "Info"),
                    str(ioc.get("source") or "Threat Intel"),
                    reputation,
                )

    return list(items.values())


# ─── Main Endpoint ────────────────────────────────────────────────────────────

@router.get("/{sha256}", response_model=IntelligenceResponse)
async def get_threat_intelligence(
    sha256: str,
    user: dict = Depends(require_analyst),
):
    """
    Retrieve live threat intelligence analysis for a given SHA256 APK hash.

    Calculates deterministic malware family attribution, VirusTotal / AlienVault / AbuseIPDB
    reputation, extracts all IOCs across static, dynamic, and network analysis,
    and returns exact status reasons for unconfigured or failing API sources.
    """
    # 1. Fetch full report (DB authoritative over thin cache entries)
    from app.routes.report import authorized_report
    sha256, report = await authorized_report(sha256, user)

    # Convert to dict if object
    if hasattr(report, "model_dump"):
        rdict = report.model_dump()
    elif hasattr(report, "dict"):
        rdict = report.dict()
    elif isinstance(report, dict):
        rdict = dict(report)
    else:
        rdict = {}

    sha256_clean = rdict.get("sha256") or sha256
    package_name = rdict.get("package_name") or "unknown"
    app_name = rdict.get("app_name") or package_name
    dynamic_available = bool(rdict.get("dynamic_available") or (rdict.get("dynamic_result") or {}).get("available"))

    # 2. Check / Trigger Threat Correlation
    tc = rdict.get("threat_correlation") or {}
    if not isinstance(tc, dict):
        tc = {}

    vt_key = _get_vt_key()
    otx_key = _get_otx_key()
    abuse_key = _get_abuseipdb_key()

    # Re-run correlation if new API keys are configured that were not queried yet
    should_recorrelate = should_recorrelate_threat_intel(tc)

    if should_recorrelate:
        try:
            dyn_urls = extract_dynamic_urls(rdict.get("dynamic_result"))
            latest = await correlate(
                sha256_clean,
                urls=_text_list(rdict.get("hardcoded_urls_ips")),
                package_name=package_name,
                dynamic_urls=dyn_urls,
            )
            tc = keep_earlier_answers(tc, latest)
            rdict["threat_correlation"] = tc
        except Exception as e:
            logger.warning(f"Live correlation execution failed: {e}")

    # 3. Deterministic Family Classification
    flags = StaticAnalysisFlags(
        has_accessibility_abuse=bool(rdict.get("has_accessibility_abuse")),
        has_sms_read_write=bool(rdict.get("has_sms_read_write")),
        has_system_alert_window=bool(rdict.get("has_system_alert_window")),
        targets_indian_banks=bool(rdict.get("targets_indian_banks")),
        # The rules read these too. Left empty, a Drinik case was shown here as
        # Xenomorph while its own report said Drinik.
        dangerous_apis_found=_text_list(
            rdict.get("dangerous_apis_found_raw") or rdict.get("dangerous_apis_found")
        ),
        hardcoded_urls_ips=_text_list(rdict.get("hardcoded_urls_ips")),
        indian_bank_packages_found=_text_list(rdict.get("indian_bank_packages_found")),
        has_reflection=bool(rdict.get("has_reflection")),
    )
    family_name, family_rule = classify_family(flags)
    if family_name == "Unknown" and rdict.get("family_classification"):
        family_name = rdict.get("family_classification")
        family_rule = "Family classified via static rule analysis"

    # 4. Sources Status Breakdown
    vt_detections = int(_coerce_score(tc.get("sha256_detections"), "sha256_detections", hi=1000))
    vt_total = int(_coerce_score(tc.get("sha256_total"), "sha256_total", hi=1000))
    vt_ratio = _coerce_score(tc.get("vt_detection_ratio"), "vt_detection_ratio", hi=1.0)
    otx_pulses = [p for p in _listed(tc.get("otx_pulses")) if isinstance(p, dict)]
    # Only the first three pulses are kept, so their number is not the count.
    otx_count = max(
        int(_coerce_score(tc.get("otx_pulse_count"), "otx_pulse_count", hi=1e6)), len(otx_pulses)
    )
    abuse_scores = [
        int(_coerce_score(ioc.get("abuse_score"), "abuse_score"))
        for ioc in _listed(tc.get("ioc_reputation"))
        if isinstance(ioc, dict) and ioc.get("source") == "AbuseIPDB"
    ]
    if vt_total > 0:
        vt_message = f"{vt_detections}/{vt_total} engines detected as malicious ({(vt_ratio*100):.0f}%)"
    elif tc.get("vt_hash_in_database") is False:
        vt_message = "API connected - hash not in VirusTotal yet (upload sample for vendor scan)"
    else:
        vt_message = "Hash lookup returned no engine stats"

    queried = set(_text_list(tc.get("sources_queried")))
    silent = set(_text_list(tc.get("sources_unavailable")))
    if tc.get("abuseipdb_checked_empty"):
        queried.add("AbuseIPDB")
    sources_status: List[SourceStatus] = []
    step_status: Dict[str, str] = {}
    for name, key, setting, known, message in (
        (
            "VirusTotal", vt_key, "VIRUSTOTAL_API_KEY",
            vt_total > 0 or tc.get("vt_hash_in_database") is False, vt_message,
        ),
        (
            "AlienVault OTX", otx_key, "OTX_API_KEY",
            otx_count > 0, f"{otx_count} threat pulses correlated",
        ),
        (
            "AbuseIPDB", abuse_key, "ABUSEIPDB_API_KEY", bool(abuse_scores),
            f"{len(abuse_scores)} IP address(es) checked" if abuse_scores
            else "No IP addresses to check",
        ),
    ):
        # What a source said earlier still counts. Silence is not a clean result.
        if name in queried and (known or name not in silent):
            status, step = "active", "completed"
            if name in silent:
                message += " (earlier answer; it did not answer now)"
        elif not key:
            status, step, message = "missing_key", "skipped", f"{setting} not configured in .env"
        else:
            status, step, message = "error", "failed", f"{name} did not answer. Try again later."
        sources_status.append(SourceStatus(name=name, status=status, message=message))
        step_status[name] = step
    active_sources = [s.name for s in sources_status if s.status == "active"]
    messages = {s.name: s.message for s in sources_status}

    # 5. Extract Detailed Vendor & Source Data
    vt_detail = VirusTotalDetail(
        available="VirusTotal" in active_sources,
        malicious=vt_detections,
        total=vt_total,
        ratio=vt_ratio,
        permalink=f"https://www.virustotal.com/gui/file/{sha256_clean}",
        vendors=_text_list(tc.get("vt_malicious_vendors")),
        reputation=int(tc.get("reputation", 0) if isinstance(tc.get("reputation"), (int, float)) else 0),
        suggested_label=tc.get("vt_family") or tc.get("known_family"),
    )

    otx_detail = AlienVaultDetail(
        available="AlienVault OTX" in active_sources,
        pulse_count=otx_count,
        # Only a campaign the correlator actually attributed. This previously
        # invented "Indian Banking Campaign" from a static bank-package flag,
        # or "Android Trojan Campaign" from the mere existence of OTX pulses.
        campaign=tc.get("campaign") or "Not attributed",
        pulses=otx_pulses,
    )

    abuseipdb_detail = AbuseIPDBDetail(
        available="AbuseIPDB" in active_sources,
        confidence=max(abuse_scores, default=0),
        reports=len(_text_list(tc.get("malicious_ips"))),
    )

    # 6. Gather Comprehensive IOCs
    iocs = _extract_all_iocs(rdict)

    # 7. Build Timeline Steps (use recorded case timestamp, not current wall clock)
    ts_str = str(rdict.get("created_at") or "")
    if "T" in ts_str:
        ts_str = ts_str.split("T", 1)[1][:8]
    timeline = [
        TimelineStep(
            step="Static Analysis & Extraction",
            status="completed",
            timestamp=ts_str,
            detail=f"Analyzed {package_name}; extracted {len(_text_list(rdict.get('hardcoded_urls_ips')))} hardcoded endpoints."
        ),
        TimelineStep(
            step="VirusTotal Hash Lookup",
            status=step_status["VirusTotal"],
            timestamp=ts_str,
            detail=messages["VirusTotal"],
        ),
        TimelineStep(
            step="AlienVault OTX Pulse Lookup",
            status=step_status["AlienVault OTX"],
            timestamp=ts_str,
            detail=messages["AlienVault OTX"],
        ),
        TimelineStep(
            step="AbuseIPDB IP Reputation",
            status=step_status["AbuseIPDB"],
            timestamp=ts_str,
            detail=messages["AbuseIPDB"],
        ),
        TimelineStep(
            step="IOC Graph Correlation",
            status="completed",
            timestamp=ts_str,
            detail=f"Correlated {len(iocs)} total indicators of compromise."
        ),
        TimelineStep(
            step="Deterministic Risk Engine",
            status="completed",
            timestamp=ts_str,
            detail=f"Computed FRS {rdict.get('final_risk_score', 0):.1f}/100 ({rdict.get('risk_band', 'UNKNOWN')})."
        ),
    ]

    # 8. AI Summary Narrative
    # AI summary.
    #
    # The fallback here used to ASSERT A VERDICT that no engine had reached:
    #
    #   "Sample X exhibits {family_name} banking trojan characteristics ...
    #    Recommended immediate SOC quarantine."
    #
    # For a benign sample with no family match that rendered as "exhibits
    # Unknown banking trojan characteristics ... Recommended immediate SOC
    # quarantine" - an invented conclusion, in a field named `ai_summary`, with
    # nothing marking it as a template. The rest of this codebase is careful
    # about exactly this (the engine explicitly removed a fabricated
    # appsec_score; _collect_observed_activities returns [] rather than a
    # placeholder). This was the exception, and the one an executive reads.
    #
    # The replacement states only what was measured, and says plainly when the
    # narrative is unavailable.
    intel_report = rdict.get("intelligence_report") or {}
    if isinstance(intel_report, dict) and intel_report.get("plain_english_narrative"):
        ai_summary = intel_report["plain_english_narrative"]
    else:
        facts = [
            f"Package {package_name} (SHA-256 {sha256_clean[:12]}…).",
            f"Deterministic risk score {rdict.get('final_risk_score', 0):.1f}/100"
            f" - {rdict.get('risk_band') or 'not scored'}.",
        ]
        facts.append(f"VirusTotal: {messages['VirusTotal'].rstrip('.')}.")

        if family_name and family_name != "Unknown":
            facts.append(f"Matched family signature: {family_name}.")
        else:
            facts.append("No known malware family signature matched.")

        facts.append(f"{len(iocs)} indicator(s) of compromise extracted.")
        facts.append(
            "AI narrative generation was unavailable for this case; the figures "
            "above are the deterministic engine's own output."
        )
        ai_summary = " ".join(facts)

    threat_score = float(tc.get("threat_score") or rdict.get("final_risk_score") or 0.0)

    return IntelligenceResponse(
        available=bool(tc.get("available")),
        mode="dynamic" if dynamic_available else "static",
        sha256=sha256_clean,
        package_name=package_name,
        app_name=app_name,
        threat_score=round(threat_score, 1),
        malware_family=family_name,
        family_rule_matched=family_rule,
        # No invented campaign attribution. These defaulted to "Indian Banking
        # Campaign" / "Android Trojan Campaign" whenever no campaign had been
        # attributed, presenting a guess as intelligence. Likewise `confidence`
        # defaulted to 85.0 for a case that carried no confidence at all, and
        # `risk_band` to "SUSPICIOUS" for a case that had not been banded.
        campaign=tc.get("campaign") or "Not attributed",
        confidence=float(rdict.get("confidence") or 0.0),
        risk_band=rdict.get("risk_band") or "Not scored",
        sources=active_sources,
        sources_status=sources_status,
        virus_total=vt_detail,
        alienvault=otx_detail,
        abuseipdb=abuseipdb_detail,
        iocs=iocs,
        timeline=timeline,
        ai_summary=ai_summary,
    )
