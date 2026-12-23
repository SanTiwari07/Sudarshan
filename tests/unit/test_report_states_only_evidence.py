"""
The report and its evidence must not say more than the run showed.

Each test pins something an earlier version printed without evidence: sample
text from another case, addresses marked malicious without a lookup, techniques
attached to ordinary app behaviour, and conditions "met" by the harness's own
words.
"""
import io

import pytest
from pypdf import PdfReader

from sudarshan_core.engines import report_theme
from sudarshan_core.engines.evidence_store import _build_record
from sudarshan_core.engines.execution_assertions import build_execution_assertions
from sudarshan_core.engines.pdf_generator import build_pdf_report, build_report_data


def _case(**extra):
    case = {
        "sha256": "ab" * 32,
        "package_name": "org.example.notes",
        "app_name": "Notes",
        "final_risk_score": 12.0,
        "base_score": 12.0,
        "risk_band": "Safe",
        "family_classification": "Unknown",
        "all_permissions": ["android.permission.INTERNET"],
        "hardcoded_urls_ips": [],
        "frs_breakdown": {"dynamic_ran": False},
    }
    case.update(extra)
    return case


def _text(case):
    reader = PdfReader(io.BytesIO(build_pdf_report(case)))
    return " ".join(" ".join(page.extract_text() for page in reader.pages).split())


def test_a_plain_case_carries_no_sample_content():
    text = _text(_case()).lower()
    for invented in ("illustrative", "drinik", "lotusintouch", "demo run", "c2 "):
        assert invented not in text
    assert "nothing in this analysis points to banking malware" in text


def test_addresses_are_not_called_malicious_without_a_lookup():
    case = _case(hardcoded_urls_ips=["See https://example.org/help for instructions."])
    assert {i["reputation"] for i in build_report_data(case).iocs} == {"Not checked"}
    text = _text(case)
    assert "https://example.org/help" in text
    assert "for instructions" not in text
    assert "malicious" not in text.lower()


def test_internet_is_not_listed_as_a_sensitive_permission():
    text = _text(_case())
    assert "Sensitive permissions" not in text


@pytest.mark.parametrize("permission, says_reads", [("SEND_SMS", False), ("RECEIVE_SMS", True)])
def test_only_apps_that_can_read_texts_are_said_to(permission, says_reads):
    text = _text(_case(risk_band="Suspicious", final_risk_score=45.0, has_sms_read_write=True,
                       all_permissions=[f"android.permission.{permission}"]))
    assert ("Asks to read text messages" in text) is says_reads
    assert ("Reset banking credentials" in text) is says_reads


def test_long_and_awkward_values_still_render():
    text = _text(_case(
        app_name="<b>Notes & \u092c\u0948\u0902\u0915</b> " + "x" * 300,
        all_permissions=[f"android.permission.CUSTOM_{i}" for i in range(150)],
        hardcoded_urls_ips=[f"https://host{i}.example.org/" + "p" * 400 for i in range(80)],
        evidence_records=[{"finding_id": f"EVID-{i:03d}", "category": "file", "severity": "HIGH",
                           "description": f"Event {i} <script> & more"} for i in range(200)],
    ))
    assert "60 more are in the case file" in text


@pytest.mark.parametrize("score, key", [(30, "safe"), (31, "suspicious"), (60, "suspicious"),
                                        (61, "high"), (89, "high"), (90, "critical")])
def test_colour_limits_match_the_engine_bands(score, key):
    assert report_theme.score_key(score) == key


def _record(category, url="https://example.org"):
    return _build_record({"category": category, "data": {
        "hook": "URL.openConnection", "url": url, "description": f"Network connection opened to: {url}"}},
        {}, "EVID-001")


def test_ordinary_app_behaviour_carries_no_attack_technique():
    assert _record("app_telemetry").mitre_technique_id == ""
    assert _record("network").mitre_technique_id == "T1437.001"


def test_opening_a_bundled_file_is_not_called_a_network_connection():
    assert _record("app_telemetry", "jar:file:/system/framework/framework.jar!/res/x").description.startswith(
        "Opened a file on the device")
    assert _record("network").description.startswith("Network connection opened to")


def _assertions(**dynamic):
    return build_execution_assertions({"available": True, **dynamic})


def test_ordinary_views_do_not_mean_accessibility_was_granted():
    assert not _assertions(api_calls=["View.sendAccessibilityEvent"]).accessibility_granted.fired
    assert _assertions(api_calls=["AccessibilityService.onAccessibilityEvent"]).accessibility_granted.fired


def test_the_harness_wording_does_not_mean_an_overlay_was_drawn():
    quiet = _assertions(
        api_calls=["WindowManager.addView"],
        frida_events={"webview": [{"data": {"description": "possible JS injection/overlay"}}],
                      "ui": [{"data": {"hook": "WindowManager.addView", "description": "non-overlay type=1"}}]})
    assert not quiet.overlay_triggered.fired
    assert _assertions(frida_events={"overlay": [
        {"data": {"hook": "WindowManager.addView", "window_type": 2038}}]}).overlay_triggered.fired
