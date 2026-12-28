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


def _known(sources, monkeypatch):
    """A case for which all three services had something bad to say."""
    from app.services import case_intel_enrichment as enrichment

    for name in ("_get_vt_key", "_get_otx_key", "_get_abuseipdb_key"):
        monkeypatch.setattr(enrichment, name, lambda: "k")
    answers, _ = sources
    answers["/files/"] = _vt(last_analysis_stats={"malicious": 45, "undetected": 15})
    answers["/file/"] = {"pulse_info": {"pulses": [{"name": f"p{i}", "tags": ["anubis"]} for i in range(4)]}}
    answers["abuseipdb"] = {"data": {"abuseConfidenceScore": "90"}}
    return answers, _look_up(["http://8.8.4.4/"])


@pytest.mark.parametrize("down", [["/files/"], ["/file/"], ["abuseipdb"], ["/files/", "abuseipdb"]])
def test_an_outage_of_some_services_keeps_what_they_said(sources, monkeypatch, down):
    answers, before = _known(sources, monkeypatch)
    for part in down:
        answers[part] = httpx.ConnectTimeout("down")
    tc._MEM_CACHE.clear()
    latest = _look_up(["http://8.8.4.4/"])
    assert latest["threat_score"] < before["threat_score"]
    after = tc.keep_earlier_answers(before, latest)
    assert len(after.pop("sources_unavailable")) == len(down)
    before.pop("sources_unavailable")
    for field, value in before.items():
        assert (sorted(after[field]) if field == "sources_queried" else after[field]) == (
            sorted(value) if field == "sources_queried" else value), field


def test_an_answer_outlives_the_key_it_was_asked_with(sources, monkeypatch):
    _, before = _known(sources, monkeypatch)
    latest = _look_up(["http://8.8.4.4/"])
    for field, value in tc._empty_result().items():
        if field.startswith(("vt_", "sha256_")):
            latest[field] = value
    latest["sources_queried"].remove("VirusTotal")
    after = tc.keep_earlier_answers(before, latest)
    assert (after["sha256_detections"], after["threat_score"]) == (45, before["threat_score"])


def test_points_taken_back_are_not_kept_because_another_service_is_down(sources, monkeypatch):
    answers, before = _known(sources, monkeypatch)
    answers["/files/"] = _vt(last_analysis_stats={"malicious": 0, "undetected": 60})
    answers["/file/"] = httpx.ConnectTimeout("down")
    tc._MEM_CACHE.clear()
    after = tc.keep_earlier_answers(before, _look_up(["http://8.8.4.4/"]))
    assert after["threat_score"] == before["threat_score"] - 30
    # A record from before the details were stored still counts for what it says.
    old = {"threat_score": 80, "sources_queried": ["AlienVault OTX"]}
    assert tc.keep_earlier_answers(old, _look_up(["http://8.8.4.4/"]))["threat_score"] == 80


@pytest.mark.parametrize("pulses", [[None], [{"tags": None}], [{"tags": [123]}], "x"])
def test_an_odd_cached_answer_is_survivable(sources, monkeypatch, pulses):
    async def cached(_indicator, kind):
        return {"found": True, "pulse_count": 1, "pulses": pulses} if kind == "otx_hash" else None

    monkeypatch.setattr(tc, "_cached_lookup", cached)
    assert _look_up()["otx_pulse_count"] == 1


async def _intelligence(monkeypatch, case, latest):
    from app.routes import intelligence, report

    async def lookup(*_a, **_k):
        return latest

    async def stored(sha, _user):
        return sha, {"sha256": SHA, "package_name": "a.b", **case}

    for name in ("_get_vt_key", "_get_otx_key", "_get_abuseipdb_key"):
        monkeypatch.setattr(intelligence, name, lambda: "k")
    monkeypatch.setattr(intelligence, "should_recorrelate_threat_intel", lambda _tc: True)
    monkeypatch.setattr(intelligence, "correlate", lookup)
    monkeypatch.setattr(report, "authorized_report", stored)
    return await intelligence.get_threat_intelligence(SHA, user={"id": 1})


SILENT = {"sources_unavailable": ["VirusTotal", "AlienVault OTX", "AbuseIPDB"]}


async def test_silence_is_not_shown_as_a_clean_result(monkeypatch):
    answer = await _intelligence(monkeypatch, {}, {**tc._empty_result(), **SILENT})
    assert {s.status for s in answer.sources_status} == {"error"}
    assert answer.sources == [] and not answer.virus_total.available
    known = {**tc._empty_result(), "available": True, "sha256_detections": 45, "sha256_total": 60,
             "sources_queried": ["VirusTotal"]}
    answer = await _intelligence(monkeypatch, {"threat_correlation": known}, {**tc._empty_result(), **SILENT})
    assert (answer.virus_total.malicious, answer.virus_total.total) == (45, 60)
    assert [s.status for s in answer.sources_status] == ["active", "error", "error"]


async def test_a_bad_reputation_replaces_an_unknown_one(monkeypatch):
    url = "http://bad.test/x"
    latest = {**tc._empty_result(), "ioc_reputation": [
        {"indicator": url, "type": "URL", "reputation": "malicious", "source": "VirusTotal"}]}
    case = {"hardcoded_urls_ips": [None, 123, url], "has_accessibility_abuse": None}
    answer = await _intelligence(monkeypatch, case, latest)
    (ioc,) = [i for i in answer.iocs if i.value == url]
    assert (ioc.reputation, ioc.severity) == ("malicious", "Critical")


def test_a_report_does_not_paint_a_missing_answer_green():
    partly = {**tc._empty_result(), "available": True, "sources_queried": ["AlienVault OTX"],
              "sources_unavailable": ["VirusTotal"]}
    html = _build_threat_intel({"threat_correlation": partly}, None)
    assert "0/0" not in html and "rep-clean" not in html
    assert "VirusTotal did not answer the last time" in html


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
    odd = {"threat_scenario_table": None, "threat_correlation": {"vt_family": "x", "campaign": None, "sha256_total": None},
           "dynamic_result": {"available": True, "dynamic_status": None, "dynamic_coverage": None, "crashes": None}}
    answer = _build_response({**_RESPONSE_DEFAULTS, **engine, **odd, "sha256": SHA}).model_dump()
    assert answer["threat_correlation"]["vt_family"] == "x"
    assert not set(tc._empty_result()) - set(answer["threat_correlation"])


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
