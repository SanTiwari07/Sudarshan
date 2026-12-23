"""
Sudarshan Standardized Gemini 2.5 Flash Intelligence Engine
============================================================
Exclusively leverages Google Gemini 2.5 Flash API for evidence-grounded
malware threat synthesis, RAG context injection, and CERT-In advisory generation.

Flow:
  Static / Dynamic / Threat Intel / Risk Engine → RAG → Gemini 2.5 Flash API
"""

import asyncio
import json
import logging
import os
from typing import Any, Dict, List, Optional

from app.rag.knowledge_base import build_rag_context, get_cert_in_recommendations
from sudarshan_core.ai.gemini_errors import (
    GeminiAllProvidersFailed,
    GeminiNonRetryableError,
    GeminiNotConfiguredError,
)
from sudarshan_core.ai.gemini_provider import gemini_is_configured, get_gemini_manager
from sudarshan_core.engines.agentic.sanitizer import sanitize

logger = logging.getLogger(__name__)


def _sanitize_evidence_value(val: Any) -> Any:
    """Recursively sanitize APK-derived strings inside evidence dicts/lists."""
    if isinstance(val, str):
        return sanitize(val)
    if isinstance(val, dict):
        return {k: _sanitize_evidence_value(v) for k, v in val.items()}
    if isinstance(val, list):
        return [_sanitize_evidence_value(v) for v in val]
    return val


# Substrings that mark a failure as transient. Anything else - a bad key, a
# revoked project, a malformed request - will fail identically on every retry,
# so retrying only adds latency to a call that cannot succeed.
_RETRYABLE_MARKERS = (
    "timeout", "timed out", "deadline",
    "429", "rate limit", "resource exhausted", "quota",
    "500", "502", "503", "504",
    "unavailable", "internal error", "connection", "temporarily",
)


def _is_retryable(exc: Exception) -> bool:
    """True when another attempt could plausibly succeed."""
    if isinstance(exc, (TimeoutError, ConnectionError, asyncio.TimeoutError)):
        return True
    if isinstance(exc, (json.JSONDecodeError, ValueError)):
        # Malformed / non-conforming model output - a resample may well fix it.
        return True
    text = f"{type(exc).__name__}: {exc}".lower()
    return any(marker in text for marker in _RETRYABLE_MARKERS)

# ─── RAG-Grounded Prompt Template ─────────────────────────────────────────────

RAG_PROMPT_TEMPLATE = """You are SUDARSHAN - a senior banking malware intelligence analyst at the Bank of India Cyber Security Operations Centre.

Your analysis is STRICTLY grounded in the verified evidence provided below.
You MUST NOT invent or guess any information not present in the evidence.
You MUST NOT name malware families unless the Family field explicitly states one.

=== VERIFIED EVIDENCE BEGIN ===
{evidence_json}
=== VERIFIED EVIDENCE END ===

=== RETRIEVED KNOWLEDGE BASE CONTEXT BEGIN ===
{rag_context}
=== RETRIEVED KNOWLEDGE BASE CONTEXT END ===

=== CERT-In RECOMMENDATIONS BEGIN ===
{cert_in_recs}
=== CERT-In RECOMMENDATIONS END ===

=== TASK ===
Using ONLY the above verified evidence and retrieved knowledge context, produce a structured intelligence report.

IMPORTANT RULES:
1. Plain English Narrative: 2–4 sentences explaining what this app does and why it is dangerous, in terms a non-technical banking executive can understand.
2. Fraud Objective: One sentence - what specific fraud this app enables (e.g., "OTP theft enabling unauthorized UPI transfers").
3. Affected Banking Apps: List only apps mentioned in the evidence.
4. MITRE Mapping: Use only techniques present in the retrieved context.
5. Banking Impact: Reference RBI/NPCI rules only from the provided regulatory context.
6. CERT-In Recommendation: Use the exact recommendations provided above.
7. Recommended Actions: 3 specific, actionable steps for the SOC analyst.
8. Customer Advisory: 1–2 sentences for non-technical customers.
9. Confidence: "High" only if multiple evidence sources confirm; "Medium" if single static source; "Low" if insufficient evidence.

You MUST respond with strictly valid JSON. No markdown. No code blocks. No extra text.

{{
    "plain_english_narrative": "...",
    "fraud_objective": "...",
    "affected_banking_apps": ["..."],
    "mitre_techniques_used": ["T1411 - ...", "..."],
    "banking_impact_assessment": "...",
    "cert_in_recommendations": ["...", "...", "..."],
    "recommended_actions": ["...", "...", "..."],
    "customer_advisory_draft": "...",
    "confidence": "High|Medium|Low",
    "analysis_note": "Based on static analysis only|Based on static + threat correlation|Based on static + dynamic + correlation"
}}"""


def _build_vide_evidence_block(vide_result: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if not vide_result:
        return {"Available": False}
    vc = vide_result.get("vide_compare") or {}
    si = vide_result.get("signer_impersonation") or {}
    block = {
        "Available": bool(vide_result.get("available")),
        "Status": vide_result.get("status", "UNKNOWN"),
        "RuleId": vc.get("rule_id"),
        "Detected": vc.get("detected"),
        "Institution": vide_result.get("visual_impersonation_institution"),
        "Confidence": vide_result.get("visual_impersonation_confidence"),
        "Scores": vc.get("scores"),
        "MatchedStrings": (vc.get("matched_strings") or [])[:12],
        "EvidenceLines": (vc.get("evidence_lines") or [])[:8],
        "SignerImpersonation": si.get("detected"),
        "CriticalVisualCluster": vide_result.get("critical_visual_cluster"),
    }
    return _sanitize_evidence_value(block)


def _build_evidence_dict(
    flags: Dict[str, Any],
    family: str,
    matched_rule: str,
    package_name: str,
    risk_result: Dict[str, Any],
    correlation: Optional[Dict] = None,
    dynamic: Optional[Dict] = None,
    vide_result: Optional[Dict] = None,
) -> Dict[str, Any]:
    """Build structured evidence dict for Gemini - strictly grounded data."""
    evidence: Dict[str, Any] = {
        "Package": package_name,
        "Family": family,
        "ClassificationRule": matched_rule,
        "FinalRiskScore": risk_result.get("final_risk_score", 0),
        "RiskBand": risk_result.get("risk_band", "Unknown"),
        "Confidence": f"{risk_result.get('confidence', 50):.0f}%",
        "FRSBreakdown": risk_result.get("frs_breakdown", {}),
        "StaticFlags": {
            "AccessibilityAbuse": flags.get("has_accessibility_abuse", False),
            "SMSInterception": flags.get("has_sms_read_write", False),
            "OverlayCapability": flags.get("has_system_alert_window", False),
            "DangerousAPIs": flags.get("dangerous_apis_found", [])[:5],
            "HardcodedURLs": flags.get("hardcoded_urls_ips", [])[:5],
            "TargetsIndianBanks": flags.get("targets_indian_banks", False),
            "BankPackagesFound": flags.get("indian_bank_packages_found", [])[:5],
        },
        "Evidence": risk_result.get("evidence", [])[:8],
        "VIDE": _build_vide_evidence_block(vide_result or risk_result.get("vide_result")),
    }

    if correlation and correlation.get("available"):
        evidence["ThreatIntelligence"] = {
            "VTDetectionRatio": f"{correlation.get('vt_detection_ratio', 0):.0%}",
            "VTMaliciousVendors": correlation.get("vt_malicious_vendors", [])[:3],
            "KnownFamily": correlation.get("known_family"),
            "Campaign": correlation.get("campaign"),
            "MaliciousIPs": correlation.get("malicious_ips", [])[:3],
            "SourcesQueried": correlation.get("sources_queried", []),
        }

    if dynamic and dynamic.get("available"):
        evidence["DynamicBehavior"] = {
            "RuntimeAPICalls": dynamic.get("api_calls", [])[:5],
            "NetworkConnections": len(dynamic.get("network_logs", [])),
            "FilesAccessed": dynamic.get("files_accessed", [])[:5],
        }

    return _sanitize_evidence_value(evidence)


def _to_str_list(val: Any) -> List[str]:
    if isinstance(val, list):
        return [str(x) for x in val if x is not None]
    if isinstance(val, str) and val.strip():
        return [val.strip()]
    return []


def _validate_report_json(parsed: Dict[str, Any], cert_recs: List[str]) -> Dict[str, Any]:
    """Validate and sanitize JSON output from Gemini."""
    if not isinstance(parsed, dict) or not parsed.get("plain_english_narrative"):
        raise ValueError("Invalid report structure - missing plain_english_narrative")

    for field in ("affected_banking_apps", "mitre_techniques_used", "cert_in_recommendations", "recommended_actions"):
        parsed[field] = _to_str_list(parsed.get(field))

    if not parsed["cert_in_recommendations"]:
        parsed["cert_in_recommendations"] = cert_recs

    if not parsed["recommended_actions"]:
        parsed["recommended_actions"] = [
            "Isolate the device from the network immediately",
            "Review all flagged permissions and API calls",
            "Submit sample hash for SOC correlation"
        ]

    return parsed


def _get_fallback_template(
    cert_recs: List[str],
    error_reason: str,
    *,
    risk_result: Optional[Dict[str, Any]] = None,
    package_name: str = "Unknown",
    family: str = "Unknown",
) -> Dict[str, Any]:
    """Honest deterministic fallback if Gemini API is unreachable or unconfigured."""
    risk = risk_result or {}
    band = str(risk.get("risk_band") or "Not scored")
    score = risk.get("final_risk_score")
    score_str = f"{float(score):.1f}/100" if isinstance(score, (int, float)) else "unavailable"
    family_note = f" Matched family: {family}." if family and family != "Unknown" else ""
    is_benign_band = band.lower() == "safe"

    narrative = (
        f"Deterministic assessment for {package_name}: risk score {score_str} ({band})."
        f"{family_note} AI narrative generation was skipped ({error_reason}); "
        f"the deterministic risk score and extracted evidence remain authoritative."
    )
    if is_benign_band:
        fraud_objective = "No high-risk banking fraud objective identified by static/deterministic rules."
        impact = "Low deterministic risk band; verify provenance and run dynamic analysis if full runtime assurance is required."
        recommended = [
            "Verify APK signing certificate and distribution source",
            "Review declared permissions and extracted endpoints if unexpected",
            "Run dynamic sandbox analysis if runtime behaviour verification is required",
        ]
        advisory = (
            "Automated static analysis did not classify this application as high risk. "
            "Confirm it was installed from an official store before use."
        )
    else:
        fraud_objective = "Requires analyst review based on deterministic static and dynamic indicators."
        impact = f"Deterministic risk band is {band} ({score_str}); manual SOC review recommended."
        recommended = [
            "Review flagged permissions, APIs, and extracted network IOCs",
            "Cross-check sample SHA-256 and endpoints against threat intelligence",
            "Quarantine affected devices if unauthorized banking activity is confirmed",
        ]
        advisory = (
            f"Automated analysis rated this application as {band}. "
            "Do not enter banking credentials until your security team completes review."
        )

    return {
        "plain_english_narrative": narrative,
        "fraud_objective": fraud_objective,
        "affected_banking_apps": [],
        "mitre_techniques_used": [],
        "banking_impact_assessment": impact,
        "cert_in_recommendations": cert_recs or [],
        "recommended_actions": recommended,
        "customer_advisory_draft": advisory,
        "confidence": "Low",
        "analysis_note": f"Deterministic engine verdict ({error_reason})",
    }


async def analyze_with_llm(
    flags: Dict[str, Any],
    family: str = "Unknown",
    matched_rule: str = "No rule matched",
    package_name: str = "Unknown",
    risk_result: Optional[Dict[str, Any]] = None,
    correlation: Optional[Dict] = None,
    dynamic: Optional[Dict] = None,
    vide_result: Optional[Dict] = None,
    max_retries: int = 3,
) -> Dict[str, Any]:
    """
    RAG-grounded Gemini 2.5 Flash intelligence analysis with exponential retry.
    """
    if risk_result is None:
        risk_result = {}

    cert_recs = get_cert_in_recommendations(family, flags)

    if not gemini_is_configured():
        logger.warning("[Gemini] No Gemini API key configured. Returning deterministic template.")
        return _get_fallback_template(
            cert_recs,
            "Gemini API key not configured",
            risk_result=risk_result,
            package_name=package_name,
            family=family,
        )

    # ── Build verified evidence & RAG context ─────────────────────────────────
    evidence = _build_evidence_dict(
        flags, family, matched_rule, package_name, risk_result,
        correlation, dynamic, vide_result,
    )
    rag_context = build_rag_context(family=family, flags=flags, correlation_result=correlation)
    evidence_json = json.dumps(evidence, indent=2)
    cert_recs_str = "\n".join(f"  {i+1}. {r}" for i, r in enumerate(cert_recs))

    prompt = RAG_PROMPT_TEMPLATE.format(
        evidence_json=evidence_json,
        rag_context=rag_context,
        cert_in_recs=cert_recs_str,
    )

    # ── Execute Gemini API call with exponential retries ──────────────────────
    #
    # BOTH the SDK call and the backoff must be awaited, not blocked on.
    # `client.models.generate_content` is the SYNCHRONOUS surface of google-genai
    # (`client.aio.models` is the async one), and `time.sleep` blocks outright.
    # Called directly from this `async def` they pinned the event loop for the
    # whole round trip plus up to 0.5+1.0+2.0 = 3.5 s of backoff, during which
    # the gateway served nothing - not /health, not another analyst's request.
    # This is called on both pipeline paths (delegated and local).
    #
    # The engine already does this correctly for every blocking step it has;
    # see analysis-engine/app/main.py and its comment about /health going quiet
    # mid-analysis. Same hazard, same fix.
    last_error: Optional[str] = None
    manager = get_gemini_manager()

    for attempt in range(max_retries):
        try:
            from google.genai import types

            result = await manager.generate_content_async(
                contents=prompt,
                config=types.GenerateContentConfig(
                    response_mime_type="application/json",
                    temperature=0.2,
                ),
            )

            if result.text:
                parsed = json.loads(result.text)
                validated = _validate_report_json(parsed, cert_recs)
                logger.info(
                    "[Gemini] RAG threat report generated successfully via %s "
                    "(provider=%s fallback_used=%s attempt=%s)",
                    result.model,
                    result.provider,
                    result.fallback_used,
                    attempt + 1,
                )
                return validated

            last_error = "empty response"
            logger.warning("[Gemini] Attempt %s/%s returned no text.", attempt + 1, max_retries)

        except GeminiNotConfiguredError as e:
            return _get_fallback_template(cert_recs, str(e), risk_result=risk_result, package_name=package_name, family=family)
        except GeminiNonRetryableError as e:
            logger.error("[Gemini] Non-retryable failure (%s); using fallback template.", e)
            return _get_fallback_template(cert_recs, str(e), risk_result=risk_result, package_name=package_name, family=family)
        except GeminiAllProvidersFailed as e:
            logger.error("[Gemini] All providers failed (%s); using fallback template.", e)
            return _get_fallback_template(cert_recs, str(e), risk_result=risk_result, package_name=package_name, family=family)
        except Exception as e:
            last_error = f"{type(e).__name__}: {e}"
            if not _is_retryable(e):
                logger.error("[Gemini] Non-retryable failure (%s); using fallback template.", last_error)
                return _get_fallback_template(cert_recs, last_error, risk_result=risk_result, package_name=package_name, family=family)
            logger.warning("[Gemini] Attempt %s/%s failed (%s).", attempt + 1, max_retries, last_error)

        if attempt < max_retries - 1:
            backoff = (2 ** attempt) * 0.5
            logger.info("[Gemini] Retrying JSON parse/validation in %.1fs...", backoff)
            await asyncio.sleep(backoff)

    logger.error("[Gemini] All Gemini report attempts exhausted. Returning fallback template.")
    return _get_fallback_template(
        cert_recs,
        f"Gemini retries exhausted ({last_error})",
        risk_result=risk_result,
        package_name=package_name,
        family=family,
    )
