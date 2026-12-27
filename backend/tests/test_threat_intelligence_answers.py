"""
What the threat databases answer must reach the score and the reports whole:
no detections lost to an empty field, no live server left unchecked, and no
"nobody was asked" when somebody was asked and did not answer.
"""

import asyncio

import httpx
import pytest

from sudarshan_core.engines.report_generator import _build_threat_intel
from sudarshan_core.services import threat_correlator as tc

SHA = "ab" * 32
FLAGGED = {"malicious": 30, "suspicious": 0, "undetected": 30, "harmless": 0,
           "timeout": 5, "type-unsupported": 10, "failure": 0}


@pytest.fixture
def sources(monkeypatch):
    """Stand-ins for the three services: {part of the address: answer}."""
    answers, asked = {}, []
    monkeypatch.setattr(tc, "_cache_get", None)
    monkeypatch.setattr(tc, "_cache_put", None)
    monkeypatch.setattr(tc, "_MEM_CACHE", {})
    for name in ("_get_vt_key", "_get_otx_key", "_get_abuseipdb_key"):
        monkeypatch.setattr(tc, name, lambda: "k")

    class Response:
        def __init__(self, body):
            self.body, self.status_code = body, 404 if body is None else 200

        def raise_for_status(self):
            return None

        def json(self):
            return self.body

    class Client:
        def __init__(self, *_a, **_k):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_a):
            return False

        async def get(self, url, params=None, **_k):
            asked.append((params or {}).get("ipAddress") or url)
            for part, body in answers.items():
                if part in url:
                    if isinstance(body, Exception):
                        raise body
                    return Response(body)
            return Response(None)

    monkeypatch.setattr(httpx, "AsyncClient", Client)
    return answers, asked


def _look_up(urls=(), live=()):
    return asyncio.run(tc.correlate(SHA, list(urls), dynamic_urls=list(live)))


def _vt(**attributes):
    return {"data": {"attributes": attributes}}


def test_detections_survive_a_missing_classification(sources):
    answers, _ = sources
    answers["/files/"] = _vt(last_analysis_stats=FLAGGED, popular_threat_classification=None,
                             last_analysis_results={"A": {"category": "malicious"}, "B": None})
    result = _look_up()
    assert result["sha256_detections"] == 30
    assert result["vt_malicious_vendors"] == ["A"]
    assert result["known_family"] is None
    assert result["threat_score"] > 0


def test_engines_without_an_opinion_do_not_water_down_the_ratio(sources):
    answers, _ = sources
    answers["/files/"] = _vt(last_analysis_stats=FLAGGED)
    result = _look_up()
    assert result["sha256_total"] == 60
    assert result["vt_detection_ratio"] == 0.5


def test_the_server_the_app_really_contacted_is_looked_up(sources):
    _, asked = sources
    static = [f"https://static{i}.test/a" for i in range(20)]
    _look_up(static, ["https://live-server.test/gate"])
    assert any("live-server.test" in url for url in asked)
    import base64
    wanted = base64.urlsafe_b64encode(b"https://live-server.test/gate").decode().rstrip("=")
    assert any(wanted in url for url in asked)


def test_one_server_is_asked_about_once(sources):
    _, asked = sources
    _look_up([f"http://203.0.113.9/{i}" for i in range(6)])
    assert asked.count("203.0.113.9") == 1


def test_confidence_counts_services_not_answers(sources):
    answers, _ = sources
    answers["abuseipdb"] = {"data": {"abuseConfidenceScore": 90}}
    one = _look_up(["http://203.0.113.1/"])
    three = _look_up([f"http://203.0.113.{i}/" for i in range(1, 4)])
    assert three["correlation_confidence"] == one["correlation_confidence"]
    assert three["sources_queried"].count("AbuseIPDB") == 1


@pytest.mark.parametrize("bad", [[None, 5, {"url": "x"}, ["y"], "", "https://ok.test/a"]])
def test_an_odd_entry_in_the_address_list_is_skipped(sources, bad):
    _, asked = sources
    _look_up(bad, bad)
    assert any("ok.test" in url for url in asked)


def test_a_family_given_as_a_record_becomes_its_name(sources):
    from app.routes.upload import _build_correlation_model

    answers, _ = sources
    answers["/file/"] = {"pulse_info": {"pulses": [
        {"name": None, "tags": None, "malware_families": [{"id": "x", "display_name": "Drinik"}]},
        *[{"name": "n", "tags": ["a", 5]}] * 5,
    ]}}
    result = _look_up()
    assert result["known_family"] == "Drinik"
    assert result["otx_pulse_count"] == 6
    assert result["threat_score"] == 20.0
    assert _build_correlation_model(result).known_family == "Drinik"


@pytest.mark.parametrize("body", [None, [], "x", {"data": None}, {"data": {"attributes": None}},
                                  {"pulse_info": None}, {"data": []}])
def test_an_empty_answer_is_survivable(sources, body):
    answers, _ = sources
    for part in ("/files/", "/urls/", "/file/", "/domain/", "abuseipdb"):
        answers[part] = body
    result = _look_up(["http://203.0.113.1/", "https://a.test/"])
    assert result["threat_score"] == 0.0


def test_a_silent_service_is_named_in_the_report_and_asked_again(sources, monkeypatch):
    from app.services import case_intel_enrichment as enrichment

    answers, _ = sources
    for part in ("/files/", "/file/"):
        answers[part] = httpx.ConnectTimeout("down")
    result = _look_up()
    assert not result["available"]
    assert result["sources_unavailable"] == ["VirusTotal", "AlienVault OTX"]

    html = _build_threat_intel({"threat_correlation": result}, None)
    assert "VirusTotal, AlienVault OTX" in html and "gave no usable answer" in html
    assert "No external source was queried" not in html

    for name in ("_get_vt_key", "_get_otx_key", "_get_abuseipdb_key"):
        monkeypatch.setattr(enrichment, name, lambda: "k")
    assert enrichment.should_recorrelate_threat_intel(result)


def test_a_failed_file_lookup_is_retried_even_if_a_link_was_answered(sources, monkeypatch):
    from app.services import case_intel_enrichment as enrichment

    answers, _ = sources
    answers["/files/"] = httpx.ConnectTimeout("down")
    answers["/urls/"] = _vt(last_analysis_stats={"harmless": 60})
    result = _look_up(["https://a.test/"])
    assert "VirusTotal" in result["sources_queried"]
    monkeypatch.setattr(enrichment, "_get_vt_key", lambda: "k")
    assert enrichment.should_recorrelate_threat_intel(result)


# ── what the gateway passes on ────────────────────────────────────────────────

def _engine_answer():
    from sudarshan_core.engines.risk_engine import calculate_risk_score

    flags = {"has_concealed_payload": True, "has_sms_read_write": True,
             "concealment_evidence": ["assets/base.apk"], "targets_indian_banks": True,
             "indian_bank_packages_found": ["com.sbi.lotusintouch"]}
    risk = calculate_risk_score(flags, dynamic_result={
        "available": True, "engine": "frida", "bfci": 0.0, "bfci_components": {},
        "dynamic_status": "PARTIAL"})
    kept = ("base_score", "ai_confidence_multiplier", "final_risk_score", "risk_band", "verdict",
            "execution_assertions", "incomplete_exercise", "frs_breakdown", "risk_explanation")
    return {"package_name": "a.b", **flags, **{k: risk[k] for k in kept}}


def test_the_upload_answer_says_as_much_as_the_saved_case():
    from app.routes.upload import _RESPONSE_DEFAULTS, _build_response

    engine = _engine_answer()
    answer = _build_response({**_RESPONSE_DEFAULTS, **engine, "sha256": SHA}).model_dump()
    for key in ("verdict", "execution_assertions", "incomplete_exercise", "has_concealed_payload",
                "concealment_evidence", "indian_bank_packages_found"):
        assert answer[key] == engine[key], key
    missing = set(engine["frs_breakdown"]) - set(answer["frs_breakdown"])
    assert not missing


@pytest.mark.asyncio
async def test_the_ai_summary_receives_the_engines_findings(monkeypatch):
    from app.routes import upload

    seen = {}

    async def fake_llm(**kwargs):
        seen.update(kwargs)
        return {}

    async def skip(*_a, **_k):
        return None

    monkeypatch.setattr(upload, "analyze_with_llm", fake_llm)
    monkeypatch.setattr(upload, "_persist_and_index", skip)
    engine = _engine_answer()
    await upload._enrich_engine_result(engine, SHA, None)
    assert seen["risk_result"]["evidence"]
    assert seen["risk_result"]["evidence"][0] in engine["risk_explanation"]["evidence_lines"]


async def test_the_intelligence_page_names_the_family_the_report_names(monkeypatch):
    from app.routes import intelligence, report

    async def no_lookup(*_a, **_k):
        return tc._empty_result()

    async def stored(sha, _user):
        return sha, {
            "sha256": SHA, "package_name": "a.b", "family_classification": "Drinik",
            "has_accessibility_abuse": True, "has_sms_read_write": True,
            "targets_indian_banks": True, "dangerous_apis_found_raw": ["DexClassLoader"],
        }

    monkeypatch.setattr(intelligence, "correlate", no_lookup)
    monkeypatch.setattr(report, "authorized_report", stored)
    answer = await intelligence.get_threat_intelligence(SHA, user={"id": 1})
    assert "Drinik" in str(answer.model_dump())
    assert "Xenomorph" not in str(answer.model_dump())
