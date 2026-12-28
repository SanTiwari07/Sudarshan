"""
Every field of a full report, one at a time, holding hostile text or a wrong type.

A stored report can hold nulls, NaN, or text where a list belongs, and much of
its text was chosen by the analysed app. No export may fail on the first or let
the second write HTML, an IDS rule, a STIX pattern or a spreadsheet formula.
"""

import copy
import csv
import io
import json
import os
import re
import sys
from pathlib import Path

import pytest

os.environ.setdefault("JWT_SECRET_KEY", "test_secret_key_for_pytest_minimum_length_32")
BACKEND = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND.parent / "shared"))
sys.path.insert(0, str(BACKEND))

from app.routes import report as routes  # noqa: E402
from sudarshan_core.engines.network_signatures import snort_text, suricata_text  # noqa: E402
from sudarshan_core.engines.pdf_generator import build_pdf_report  # noqa: E402
from sudarshan_core.engines.report_generator import build_report  # noqa: E402
from sudarshan_core.engines.report_shape import tidy_report  # noqa: E402

SHA = "ab12cd34" + "0f" * 28
MARKUP = '<img src=x onerror=1>"\'\nINJECTED'
WRONG = [None, float("nan"), "", "text", True, [], {}, [None], [1], {"a": None}]


# fmt: off
def report():
    return {
  "case_id":"C1","sha256":SHA,"sha1":"a"*40,"md5":"b"*32,"package_name":"com.example.app","app_name":"App","version_name":"1.0","apk_size":"3 MB",
  "analysis_mode":"androguard","created_at":"2026-08-11T14:20:00+00:00","base_score":80.0,"ai_confidence_multiplier":1.2,"final_risk_score":96.0,
  "confidence":91,"risk_band":"Critical","recommended_action":"Block","family_classification":"Drinik","matched_rule":"r",
  "all_permissions":["android.permission.READ_SMS","android.permission.INTERNET"],"dangerous_permissions":["android.permission.READ_SMS"],
  "hardcoded_urls_ips":["http://evil.example/a","8.8.8.8"],"hardcoded_secrets":["key=1"],"suspicious_strings":["s"],"domains":{"evil.example":{}},
  "certificate":{"subject":"CN=x","issuer":"CN=y","not_before":"2020","not_after":"2030"},"activities":["a.A"],"services":["a.S"],"services_list":["a.S"],"receivers":["a.R"],
  "manifest_findings":[{"severity":"HIGH","title":"t","description":"d","component":"c"}],"code_findings":[{"severity":"HIGH","title":"t","description":"d","file":"f"}],
  "obfuscation_score":0.7,"has_reflection":True,"targets_indian_banks":True,"indian_bank_packages_found":["com.sbi"],"has_accessibility_abuse":True,"has_sms_read_write":True,"has_system_alert_window":True,
  "dangerous_apis_found":["A.b"],"dangerous_apis_found_raw":["A.b"],"jadx_enrichment":{"signature_matches":["m"]},"concealment_evidence":["e"],"limited_static_visibility":True,"has_concealed_payload":True,
  "analysis_completeness":{"static_error":"e","dynamic_frida":True},
  "frs_breakdown":{"stei":79.0,"dynamic":86.0,"correlation":74.0,"banking_impact":80.0,"vide":70.0,"formula_used":"full_frs","dynamic_ran":True,"dynamic_conclusive":True,"dynamic_status":"COMPLETED",
     "stei_axes":{"ct":100.0,"bt":40.0,"pr":71.0,"ob":70.0,"ir":10.0},"stei_axes_excluded":["IR"],"axes_used":{"stei":0.5,"dynamic":0.5},"axes_excluded":["vide"],"concealed_payload":True},
  "dynamic_analysis":{"available":True,"dynamic_status":"COMPLETED","sandbox_provider":"genymotion","frida_version":"17","android_version":"13","analysis_duration":30.0,"total_hooks_installed":42,"total_events_captured":18,"bfci":86.0,"behavior_summary":["b"],
     "coverage_metrics":{"total_screens_discovered":4,"unique_screens_visited":3,"exploration_coverage_percent":75.0,"nodes_interacted":9,"loops_detected_and_broken":1,"permissions_granted":2},
     "network_logs":[{"url":"http://evil2.example/","host":"evil2.example","method":"GET"}],"screenshots":[{"screenshot_id":"SCR-001","filename":"screenshots/a.png","label":"l","reason":"r","timestamp_ms":1000,"quality":"A","activity":"act","foreground_package":"p","linked_evidence_ids":["EVID-001"],"investigative_claim":"c","source":"s","correlation_status":"causal"}],
     "resilience_actions":[{"action":"a","label":"l","detail":"d","status":"OK"}],"permission_findings":{"profile":{"category":"BANKING","signals":["s"],"confidence":"HIGH"},"records":[{"permission":"android.permission.READ_SMS","severity":"HIGH","classification":"c","declared":True,"granted":True}]},
     "investigation":{"transitions":[{"elapsed_seconds":3,"from":"A","to":"B","reason":"r"}]},"crashes":[{"crash_type":"ANR","summary":"s","confidence":"HIGH","severity":"HIGH"}]},
  "investigation":{"transitions":[{"elapsed_seconds":3,"from":"A","to":"B","reason":"r"}]},"crashes":[{"crash_type":"ANR","summary":"s","confidence":"HIGH","severity":"HIGH"}],
  "permission_findings":{"profile":{"category":"BANKING","signals":["s"],"confidence":"HIGH"},"records":[{"permission":"android.permission.READ_SMS","severity":"HIGH","classification":"c","declared":True,"granted":True}]},
  "threat_correlation":{"available":True,"sha256_detections":38,"sha256_total":70,"vt_detection_ratio":0.5,"vt_malicious_count":38,"vt_total_engines":70,"vt_malicious_vendors":["V"],"otx_pulse_count":3,"abuseipdb_score":71.0,"known_family":"Drinik","campaign":"Camp","threat_score":74.0,"sources_queried":["VirusTotal"],
     "ioc_reputation":[{"indicator":"evil.example","type":"domain","reputation":"malicious","source":"OTX","confidence":0.9}]},
  "vide":{"available":True,"status":"OK","analyzed":True,"visual_impersonation_detected":True,"visual_impersonation_institution":"SBI","visual_impersonation_confidence":0.74,"visual_impersonation_tier":"high","visual_impersonation_tier_label":"High similarity",
     "forensic_breakdown":{"ui_text":{"score":0.8,"matched_strings":["m"]},"view_hierarchy":{"score":0.5},"color_scheme":{"score":0.6,"matches":[{"baseline_hex":"#112233","suspect_hex":"#112234","delta_e":0.5,"verdict":"MATCH"}]}},"findings":[{"id":"VIDE-F001","title":"t","severity":"HIGH","description":"d"}]},
  "intelligence_report":{"plain_english_narrative":"n","fraud_objective":"f","affected_banking_apps":["a"],"mitre_techniques_used":["T1417.001 \u2014 Input Capture","T1582 - SMS Control"],"cert_in_recommendations":["c"],"recommended_actions":["r"],"customer_impact":"i","banking_impact":"b"},
  "executive_view":{"plain_english_narrative":"n","fraud_objective":"f","customer_impact":"i","banking_impact":"b","cert_in_recommendations":["c"],"customer_advisory_draft":"d"},
  "risk_explanation":{"summary":"s","top_factors":["f"],"why":["w"]},
  "threat_scenario_table":[{"scenario":"s","likelihood":"High","impact":"High","risk":"High","evidence":"e","stei":1.0,"status":"MATCHED","confidence":92,"mitre":["T1417"]}],
  "evidence_records":[{"finding_id":"EVID-001","category":"c","description":"d","severity":"HIGH","mitreId":"T1628","api":"A.b","timestamp":1700000000000}],
  "fraud_workflow":{"stages":[{"label":"L","stage_name":"S","detail":"d","technique_id":"T1418","description":"d","confidence":0.9,"evidence_ids":["EVID-001"]},{"label":"P","is_precondition":True,"description":"d","confidence":1.0,"technique_id":"T1"}],"fraud_sequence_detected":True,"sequence_label":"X","chain_confidence":0.85},
  "execution_assertions":{"assertions":[{"name":"n","status":"PASS","detail":"d","observed":"o","label":"l"}],"summary":"s","triggered":1,"total":2,"verdict":"V"},"verdict":"Critical","incomplete_exercise":False,
 }
EVID={"records":[{"finding_id":"EVID-001","timestamp":1700000000000,"api":"A.b","description":"d","severity":"HIGH","mitre_technique_id":"T1409","category":"SMS","raw":{"a":1}}]}
# fmt: on


def leaves(o,p=()):
    if isinstance(o,dict):
        yield p
        for k,v in o.items(): yield from leaves(v,p+(k,))
    elif isinstance(o,list):
        yield p
        for i,v in enumerate(o): yield from leaves(v,p+(i,))
    else: yield p


def swapped(tree, path, value):
    tree = copy.deepcopy(tree)
    node = tree
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value
    return tree


def variants(tree, values):
    for path in leaves(tree):
        if path:
            for value in values:
                yield "/".join(map(str, path)), value, swapped(tree, path, value)


@pytest.fixture
def html(tmp_path):
    def render(result, evidence=EVID):
        (tmp_path / "evidence.json").write_text(json.dumps(evidence), encoding="utf-8")
        return build_report(result, apk_dir=tmp_path)
    return render


def test_no_field_can_write_markup_into_the_html_report(html):
    whole = html(report())
    assert "Input Capture" in whole and "a.S" in whole, "the sample report must fill the sections"
    for name, _, result in variants(report(), [MARKUP]):
        assert "<img src=x" not in html(result), name
    for name, _, evidence in variants(EVID, [MARKUP]):
        assert "<img src=x" not in html(report(), evidence), name


def test_no_wrong_type_stops_the_html_report(html):
    for name, value, result in variants(report(), WRONG):
        try:
            html(result)
        except Exception as exc:  # noqa: BLE001
            pytest.fail(f"{name} = {value!r}: {type(exc).__name__}: {exc}")


@pytest.mark.parametrize("path", [
    "final_risk_score", "all_permissions", "frs_breakdown", "dynamic_analysis", "package_name",
    "intelligence_report", "threat_correlation", "fraud_workflow", "vide", "manifest_findings",
])
def test_no_wrong_type_stops_the_pdf_report(path):
    for value in WRONG:
        assert build_pdf_report(swapped(report(), (path,), value)).startswith(b"%PDF")


RULE_LINE = re.compile(
    r'(#.*|alert \S+ \$HOME_NET any -> \S+ \S+ \(msg:"(?:[^"\\;]|\\.)*";[^\n]*rev:1;\))?'
)


@pytest.mark.parametrize("text", [
    MARKUP,
    'a.example"; sid:1;)\nalert tcp any any -> any any (msg:"INJECTED";)',
    "http://[bad",
    "fe80::1%x\nalert INJECTED",
    "2001:4860::1%x\nalert INJECTED",
    "x" * 79 + '"',
    "x" * 79 + "\\",
])
def test_no_field_can_write_a_network_rule(text):
    for name, _, result in variants(report(), [text]):
        for rules in (suricata_text(result, SHA), snort_text(result, SHA)):
            for line in rules.split("\n"):
                assert RULE_LINE.fullmatch(line), (name, line)


def test_a_pipe_is_not_read_as_the_start_of_a_hex_block():
    from sudarshan_core.engines.network_signatures import escape_content

    assert escape_content("a|b") == "a|7C|b"


def test_stix_patterns_hold_the_address_as_data():
    result = {**report(), "hardcoded_urls_ips": ["http://x/' OR file:name = 'a\\"]}
    bundle = routes._build_stix_bundle(result)
    patterns = [o["pattern"] for o in bundle["objects"] if o["type"] == "indicator"]
    assert patterns[1] == r"[url:value = 'http://x/\' OR file:name = \'a\\']"
    for name, value, changed in variants(report(), [MARKUP, *WRONG]):
        json.dumps(routes._build_stix_bundle(changed), allow_nan=False)


def test_stix_names_techniques_by_id():
    names = {
        o["name"]: o["external_references"][0]
        for o in routes._build_stix_bundle(report())["objects"] if o["type"] == "attack-pattern"
    }
    first = names["T1417.001 \u2014 Input Capture"]
    assert first["external_id"] == "T1417.001"
    assert first["url"] == "https://attack.mitre.org/techniques/T1417/001/"


async def test_text_exports_keep_one_indicator_to_a_line(monkeypatch):
    result = {
        **report(),
        "package_name": "com.a\nurl,http://planted/,malicious,x,y",
        "hardcoded_urls_ips": ["=HYPERLINK(1)", "http://a/?x=1,2", "http://b/\nhttp://planted/", None],
    }

    async def allowed(sha256, user):
        return sha256, result

    monkeypatch.setattr(routes, "authorized_report", allowed)
    table = (await routes.export_iocs_csv(SHA, user={})).body.decode()
    rows = list(csv.reader(io.StringIO(table)))
    assert all(len(row) == 5 for row in rows)
    assert [r[1] for r in rows if r[0] == "url"] == [
        "'=HYPERLINK(1)", "http://a/?x=1,2", "http://b/ http://planted/",
    ]
    listing = (await routes.export_iocs_txt(SHA, user={})).body.decode().split("\n")
    assert len(listing) == 6 and listing[1].startswith("# Package: com.a url")


def test_a_manifest_cannot_name_a_file_outside_the_sample(html, tmp_path):
    outside = tmp_path.parent / "outside-secret.png"
    outside.write_bytes(b"SECRET")
    (tmp_path / "screenshots").mkdir()
    (tmp_path / "screenshots" / "a.png").write_bytes(b"FRAME")
    names = ["../outside-secret.png", str(outside), "screenshots/../../outside-secret.png"]
    (tmp_path / "screenshots" / "manifest.json").write_text(
        json.dumps({"screenshots": [{"screenshot_id": f"S{i}", "filename": n} for i, n in enumerate(names)]
                    + [{"screenshot_id": "OK", "filename": "screenshots/a.png"}]}), encoding="utf-8")
    page = html(report())
    assert "U0VDUkVU" not in page, "a file outside the sample's folder was put in the report"
    assert "RlJBTUU=" in page


def test_an_app_that_resembles_no_bank_is_not_accused(html):
    result = report()
    result["vide"].update(visual_impersonation_detected=False, visual_impersonation_confidence=0.3)
    page = html(result)
    assert "NO IMPERSONATION DETECTED" in page and "Impersonation of" not in page


def test_the_report_given_is_not_changed():
    given = report()
    given["final_risk_score"] = None
    before = copy.deepcopy(given)
    tidy_report(given)
    assert given == before


def test_the_pdf_says_why_threat_databases_did_not_count():
    from pypdf import PdfReader

    def text(looked_up):
        case = report()
        case["frs_breakdown"]["axes_excluded"] = ["correlation"]
        case["threat_correlation"] = {"available": looked_up, "vt_hash_in_database": False if looked_up else None}
        return " ".join(page.extract_text() for page in PdfReader(io.BytesIO(build_pdf_report(case))).pages)

    assert "Too little known" in text(True)
    assert "Too little known" not in text(False)
