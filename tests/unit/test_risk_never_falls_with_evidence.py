"""
More evidence against an app must never make its score lower, an app must not
gain by fighting the sandbox, and a badly formed field must not stop the score.
"""

import itertools
import math

import pytest

from sudarshan_core.engines.bfci_scorer import BFCI_WEIGHTS
from sudarshan_core.engines.risk_engine import (
    calculate_risk_score,
    reconcile_frs_breakdown,
)

SIGNALS = {
    "has_accessibility_abuse": True,
    "has_sms_read_write": True,
    "has_system_alert_window": True,
    "has_reflection": True,
    "dangerous_apis_found": ["DexClassLoader", "System.loadLibrary"],
    "hardcoded_urls_ips": ["http://a.test", "http://b.test", "http://c.test"],
    "obfuscation_score": 0.9,
}
BANK = {"targets_indian_banks": True, "indian_bank_packages_found": ["com.sbi.lotusintouch"]}
PERMS = ["android.permission.READ_SMS", "android.permission.CAMERA"]


def _stei(flags, perms=PERMS):
    return calculate_risk_score(flags, all_permissions=perms)["frs_breakdown"]["stei"]


@pytest.mark.parametrize("concealed", [False, True])
def test_adding_any_signal_never_lowers_the_static_score(concealed):
    names = list(SIGNALS) + ["bank"]
    scores = {}
    for size in range(len(names) + 1):
        for chosen in itertools.combinations(names, size):
            flags = {"has_concealed_payload": concealed}
            for name in chosen:
                flags.update(BANK if name == "bank" else {name: SIGNALS[name]})
            scores[frozenset(chosen)] = _stei(flags)
    for chosen, score in scores.items():
        for name in chosen:
            assert score >= scores[chosen - {name}], (sorted(chosen), name)


def test_hiding_the_payload_never_lowers_the_static_score():
    for size in range(len(SIGNALS) + 1):
        for chosen in itertools.combinations(SIGNALS, size):
            flags = {name: SIGNALS[name] for name in chosen}
            assert _stei(dict(flags, has_concealed_payload=True)) >= _stei(flags)


def test_the_published_weights_rebuild_the_static_score():
    for flags in ({"has_system_alert_window": True}, dict(SIGNALS, **BANK)):
        breakdown = calculate_risk_score(
            dict(flags, has_concealed_payload=True), all_permissions=PERMS
        )["frs_breakdown"]
        rebuilt = sum(breakdown["stei_axes"][axis] * weight
                      for axis, weight in breakdown["stei_weights_used"].items())
        assert rebuilt == pytest.approx(breakdown["stei"], abs=0.05)
        assert not set(breakdown["stei_weights_used"]) & set(breakdown["stei_axes_excluded"])


# ── a file no database knows ──────────────────────────────────────────────────

def _intel(score, seen=False):
    return {"available": True, "vt_hash_in_database": seen, "threat_score": score, "sources_queried": ["VirusTotal"]}


RUNS = [None, {"available": True, "engine": "frida", "bfci": 30.0, "bfci_components": {"network": 30.0}}]


@pytest.mark.parametrize("flags", [{}, dict(SIGNALS, **BANK)])
@pytest.mark.parametrize("run", RUNS)
def test_a_file_virustotal_never_saw_does_not_score_lower(flags, run):
    def score(intel):
        return calculate_risk_score(flags, all_permissions=PERMS, dynamic_result=run, correlation_result=intel)
    without = score(None)
    unknown = score(_intel(0))
    assert unknown["final_risk_score"] == without["final_risk_score"]
    assert "correlation" in unknown["frs_breakdown"]["axes_excluded"]
    assert any("never seen" in line for line in unknown["risk_explanation"]["component_evidence"]["correlation"])
    # What other sources found can only raise it.
    scores = [score(_intel(points))["final_risk_score"] for points in range(0, 101, 5)]
    assert scores == sorted(scores) and scores[-1] > scores[0]


def test_a_file_virustotal_knows_as_clean_still_counts():
    flags = dict(SIGNALS, **BANK)
    known = calculate_risk_score(flags, all_permissions=PERMS, correlation_result=_intel(0, seen=True))
    assert "correlation" in known["frs_breakdown"]["axes_used"]
    assert known["final_risk_score"] < calculate_risk_score(flags, all_permissions=PERMS)["final_risk_score"]


# ── fighting the sandbox ──────────────────────────────────────────────────────

QUIT = {"hook": "Process.killProcess", "severity": "CRITICAL"}
PROBE = {"hook": "Build.MODEL", "severity": "LOW"}
OURS = {"hook": "Build.<static fields>", "severity": "HIGH"}


def _run(**extra):
    return dict({"available": True, "engine": "frida", "bfci": 0.0, "bfci_components": {}}, **extra)


def test_an_app_that_quits_does_not_lower_its_own_score():
    strong = dict(SIGNALS, **BANK)
    static = calculate_risk_score(strong, family="SOVA", all_permissions=PERMS)
    fought = calculate_risk_score(
        strong, family="SOVA", all_permissions=PERMS,
        dynamic_result=_run(anti_analysis_events=[QUIT]),
    )
    assert static["final_risk_score"] > 45
    assert fought["final_risk_score"] >= static["final_risk_score"]
    assert fought["frs_breakdown"]["static_floor_applied"]


def test_a_little_fraud_on_top_of_fighting_does_not_score_less():
    def dynamic(bfci):
        return calculate_risk_score({}, dynamic_result=_run(
            anti_analysis_events=[QUIT], bfci=bfci, bfci_components={"network": bfci},
        ))["frs_breakdown"]["dynamic"]
    assert dynamic(0.0) <= dynamic(3.0) <= dynamic(60.0)
    assert dynamic(60.0) == 60.0


def test_quitting_does_not_count_as_having_shown_the_hidden_code():
    result = calculate_risk_score(
        {"has_concealed_payload": True}, dynamic_result=_run(anti_analysis_events=[QUIT])
    )
    assert result["risk_band"] != "Safe"
    assert result["frs_breakdown"]["verdict_floored_for_visibility"]


def test_an_app_that_quits_is_not_called_safe():
    result = calculate_risk_score({}, dynamic_result=_run(anti_analysis_events=[QUIT]))
    assert result["risk_band"] != "Safe"


@pytest.mark.parametrize("ordinary", [
    {"network_logs": ["GET https://api.example/x"]},
    {"activities_triggered": ["Main"]},
    {"api_calls": ["View.onClick"], "bfci": 4.0, "bfci_components": {"network": 80}},
])
@pytest.mark.parametrize("engine", ["frida", "mobsf"])
def test_one_ordinary_act_before_quitting_changes_nothing(engine, ordinary):
    run = _run(**{"anti_analysis_events": [QUIT], "engine": engine, **ordinary})
    assert calculate_risk_score({}, dynamic_result=run)["risk_band"] != "Safe"
    hidden = calculate_risk_score({"has_concealed_payload": True}, dynamic_result=run)
    assert hidden["risk_band"] != "Safe"
    assert hidden["frs_breakdown"]["verdict_floored_for_visibility"]
    strong = dict(SIGNALS, **BANK)
    static = calculate_risk_score(strong, family="SOVA", all_permissions=PERMS)
    fought = calculate_risk_score(strong, family="SOVA", all_permissions=PERMS, dynamic_result=run)
    assert fought["final_risk_score"] >= static["final_risk_score"]


def test_an_app_that_closes_after_everything_was_tried_did_not_quit():
    done = {"coverage_ratio": 0.9, "dynamic_complete": True, "dynamic_valid": True}
    run = _run(anti_analysis_events=[QUIT], api_calls=["View.onClick"], dynamic_coverage=done)
    assert not calculate_risk_score({}, dynamic_result=run)["frs_breakdown"]["verdict_floored_for_evasion"]


def test_the_text_says_only_what_was_seen():
    probe = {"hook": "Debug.isDebuggerConnected", "severity": "HIGH"}
    for event, ends in ((QUIT, True), (probe, False)):
        lines = calculate_risk_score({}, dynamic_result=_run(anti_analysis_events=[event]))[
            "risk_explanation"]["component_evidence"]["dynamic"]
        assert any("end its own process" in line for line in lines) is ends


@pytest.mark.parametrize("bfci", [float("inf"), 10 ** 400, "nan"])
def test_an_impossible_total_does_not_make_a_run_conclusive(bfci):
    assert not calculate_risk_score({}, dynamic_result=_run(bfci=bfci))["frs_breakdown"]["dynamic_conclusive"]


@pytest.mark.parametrize("key", ["hook", "method"])
def test_our_own_disguise_is_never_the_apps_behaviour(key):
    ours = {key: "Build.<static fields>", "severity": "CRITICAL"}
    for run in (_run(anti_analysis_events=[ours]), _run(api_calls=["Build.<static fields>"])):
        assert not calculate_risk_score({}, dynamic_result=run)["frs_breakdown"]["dynamic_conclusive"]
    odd = calculate_risk_score({}, dynamic_result=_run(anti_analysis_events=[QUIT, {"hook": ["x"]}]))
    assert odd["risk_band"] != "Safe"


def test_a_stored_sum_is_not_described_anew():
    stored = {"stei": 40.0, "axes_used": {"stei": 1.0}, "axes_excluded": ["dynamic"], "dynamic_conclusive": False}
    assert reconcile_frs_breakdown(stored, _run(bfci=60.0)).items() >= stored.items()


def _blank_run(events):
    return _run(anti_analysis_events=events,
                launch_timeline={"first_activity": None, "first_window": None})


def test_the_sandbox_hiding_itself_is_not_held_against_the_app():
    ours = calculate_risk_score({}, dynamic_result=_blank_run([OURS]))
    assert not ours["frs_breakdown"]["verdict_floored_for_evasion"]

    theirs = calculate_risk_score({}, dynamic_result=_blank_run([OURS, PROBE]))
    assert theirs["frs_breakdown"]["verdict_floored_for_evasion"]
    assert any("performed 1 anti-analysis" in line
               for line in theirs["risk_explanation"]["component_evidence"]["dynamic"])


def test_a_full_run_that_saw_only_ordinary_behaviour_still_lowers_the_score():
    flags = {"has_sms_read_write": True}
    seen = _run(api_calls=["View.onClick"], network_logs=["GET https://api.example/x"],
                activities_triggered=["Main", "Settings"], dynamic_status="COMPLETE")
    assert (calculate_risk_score(flags, dynamic_result=seen)["final_risk_score"]
            < calculate_risk_score(flags)["final_risk_score"])


# ── badly formed input ────────────────────────────────────────────────────────

BAD = [None, float("nan"), float("inf"), "text", 7, -1, True, [], [None], [1, {"a": 1}], {}, {"a": None}]


def _healthy(result):
    assert math.isfinite(result["final_risk_score"])
    assert 0.0 <= result["final_risk_score"] <= 100.0
    assert result["risk_band"] in {"Safe", "Suspicious", "High Risk", "Critical"}


@pytest.mark.parametrize("bad", BAD, ids=repr)
def test_no_single_bad_field_stops_the_score(bad):
    flags = dict(SIGNALS, **BANK, has_concealed_payload=True, concealment_evidence=["x"])
    dynamic = _run(
        api_calls=["a"], network_logs=["b"], files_accessed=["/sdcard/x"], screenshots=["s"],
        anti_analysis_events=[QUIT], bfci_evidence=["e"], frida_events={"sms": [{"hook": "h"}]},
        evidence=[{"category": "SMS"}], launch_timeline={}, dynamic_status="PARTIAL",
        dynamic_coverage={"coverage_ratio": 0.2, "goals_total": 3, "limitations": []},
        runtime_attempted=True, outcome="FAILED",
    )
    correlation = {"available": True, "threat_score": 40.0, "threat_score_sources": ["VT"],
                   "known_family": "SOVA", "campaign": "c"}
    vide = {"visual_impersonation_detected": True, "visual_impersonation_confidence": 0.9,
            "visual_impersonation_institution": "SBI", "critical_visual_cluster": False,
            "signer_impersonation": {"detected": False, "evidence_lines": []},
            "vide_compare": {"evidence_lines": ["l"]}}

    for part in (flags, dynamic, correlation, vide):
        for key in part:
            before = part[key]
            part[key] = bad
            for engine in ("frida", "mobsf"):
                if part is not dynamic or key != "engine":
                    dynamic["engine"] = engine
                result = calculate_risk_score(
                    flags, dynamic_result=dynamic, correlation_result=correlation,
                    vide_result=vide, all_permissions=PERMS,
                )
                _healthy(result)
                reconcile_frs_breakdown(result["frs_breakdown"], dynamic)
            part[key] = before
    for name in ("ai_confidence", "dynamic_result", "correlation_result", "family",
                 "all_permissions", "vide_result"):
        _healthy(calculate_risk_score(flags, **{name: bad}))
    _healthy(calculate_risk_score(bad))


def test_an_unreadable_confidence_changes_nothing():
    assert (calculate_risk_score(SIGNALS, ai_confidence=False)["final_risk_score"]
            == calculate_risk_score(SIGNALS)["final_risk_score"])
    flags = dict(SIGNALS)
    plain = calculate_risk_score(flags)["final_risk_score"]
    for bad in (None, float("nan"), "x"):
        assert calculate_risk_score(flags, ai_confidence=bad)["final_risk_score"] == plain


def test_a_permission_or_bank_listed_twice_counts_once():
    once = calculate_risk_score(BANK, all_permissions=["android.permission.READ_SMS"])
    twice = calculate_risk_score(
        dict(BANK, indian_bank_packages_found=BANK["indian_bank_packages_found"] * 2),
        all_permissions=["android.permission.READ_SMS", "android.permission.READ_SMS", "READ_SMS"],
    )
    assert twice["final_risk_score"] == once["final_risk_score"]


def test_scoring_leaves_the_callers_records_alone():
    correlation = {"available": True, "threat_score": 40.0, "known_family": "SOVA",
                   "threat_score_sources": ["VirusTotal"]}
    for _ in range(3):
        calculate_risk_score({}, correlation_result=correlation)
    assert correlation["threat_score_sources"] == ["VirusTotal"]


def test_shell_and_code_loading_count_when_the_total_is_worked_out_here():
    result = calculate_risk_score({}, dynamic_result=_run(
        api_calls=["ProcessBuilder.start"], bfci_components={"code_execution": 100.0}))
    assert result["frs_breakdown"]["dynamic"] == pytest.approx(
        100.0 * BFCI_WEIGHTS["code_execution"])


# ── stored cases ──────────────────────────────────────────────────────────────

def test_an_old_case_is_not_given_a_threat_intelligence_weight_it_never_had():
    run = _run(api_calls=["x"])
    old = reconcile_frs_breakdown({"stei": 40.0, "correlation": 0.0}, run)
    assert "correlation" in old["axes_excluded"]
    answered = reconcile_frs_breakdown({"stei": 40.0, "correlation": 30.0}, run)
    assert "correlation" in answered["axes_used"]
    current = reconcile_frs_breakdown(
        {"correlation": 0.0, "axes_used": {"stei": 0.5, "correlation": 0.5}}, run)
    assert "correlation" in current["axes_used"]
