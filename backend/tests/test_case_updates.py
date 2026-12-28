"""Saving a case again must not undo what an analyst recorded on it."""

import os
import sys
from pathlib import Path

import pytest
import pytest_asyncio

os.environ.setdefault("JWT_SECRET_KEY", "test_secret_key_for_pytest_minimum_length_32")
BACKEND = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND.parent / "shared"))
sys.path.insert(0, str(BACKEND))

from httpx import ASGITransport, AsyncClient  # noqa: E402

from app.auth.auth import require_analyst, require_soc_lead  # noqa: E402
from app.db import database as db  # noqa: E402
from app.main import app  # noqa: E402
from app.routes import cases, report  # noqa: E402
from sudarshan_core.models.schemas import CodeFinding  # noqa: E402

SHA = "e" * 64
RESULT = {
    "sha256": SHA, "package_name": "com.example", "final_risk_score": 40.0, "risk_band": "Suspicious",
    "created_at": "2026-01-01T00:00:00+00:00", "dynamic_analysis": {"available": False, "note": "x"},
}


@pytest_asyncio.fixture(loop_scope="session")
async def lead(fresh_database):
    report._report_cache.clear()
    user = {"id": await db.create_user("lead", "x", role="soc_lead"), "role": "soc_lead", "username": "lead"}
    for need in (require_analyst, require_soc_lead):
        app.dependency_overrides[need] = lambda: user
    yield user
    app.dependency_overrides.clear()
    report._report_cache.clear()


async def decided(user):
    await db.save_case(SHA, RESULT, analyst_id=user["id"])
    await db.set_case_status(SHA, "IN_REVIEW")
    await db.set_case_verdict(SHA, "FALSE_POSITIVE", "our own test build", user["id"])
    await db.assign_case(SHA, user["id"])


async def test_a_second_save_keeps_the_analysts_decision(lead):
    await decided(lead)
    await db.save_case(SHA, {**RESULT, "final_risk_score": 55.0})
    case = await db.get_case(SHA)
    assert case["final_risk_score"] == 55.0
    assert (case["status"], case["analyst_verdict"], case["verdict_reason"]) == (
        "IN_REVIEW", "FALSE_POSITIVE", "our own test build",
    )
    assert case["assigned_to"] == case["analyst_id"] == lead["id"]
    assert case["created_at"] == RESULT["created_at"], "an update keeps the case's date"

    await db.save_case(SHA, {**RESULT, "created_at": "2026-02-02T00:00:00+00:00"})
    assert (await db.get_case(SHA))["created_at"] == "2026-02-02T00:00:00+00:00"


async def test_a_save_without_a_date_or_by_someone_else_keeps_both(lead):
    await decided(lead)
    other = await db.create_user("second", "x", role="analyst")
    await db.save_case(SHA, {k: v for k, v in RESULT.items() if k != "created_at"}, analyst_id=other)
    case = await db.get_case(SHA)
    assert (case["created_at"], case["analyst_id"]) == (RESULT["created_at"], lead["id"])


async def test_the_owner_is_the_one_in_the_table(lead):
    await db.save_case(SHA, {**RESULT, "analyst_id": 999}, analyst_id=None)
    assert (await db.get_case(SHA))["analyst_id"] is None


async def test_a_case_can_be_unassigned_and_reopened_after_it_was_saved_again(lead):
    await decided(lead)
    await db.set_case_status(SHA, "CLOSED")
    case = await db.get_case(SHA)
    assert case["closed_at"]
    await db.save_case(SHA, case)
    await db.assign_case(SHA, None)
    await db.set_case_status(SHA, "OPEN")
    case = await db.get_case(SHA)
    assert (case["status"], case["assigned_to"], case["closed_at"]) == ("OPEN", None, None)


async def test_a_case_can_be_assigned_by_its_shortened_hash(lead):
    await db.save_case(SHA, RESULT, analyst_id=lead["id"])
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        answer = await client.patch(f"/api/v1/cases/{SHA[:12]}/assign", json={"assigned_to": lead["id"]})
    assert answer.json()["sha256"] == SHA
    assert (await db.get_case(SHA))["assigned_to"] == lead["id"]


def test_an_apostrophe_in_a_comment_does_not_hide_a_parameter():
    from app.db.pool import convert_qmark_to_dollar

    assert convert_qmark_to_dollar("SELECT 1 -- don't?\nWHERE a = ? AND b = '--?' AND c = ?") == (
        "SELECT 1 -- don't?\nWHERE a = $1 AND b = '--?' AND c = $2"
    )
    assert convert_qmark_to_dollar("SELECT 1 /* don't ? */ WHERE a = ?") == "SELECT 1 /* don't ? */ WHERE a = $1"


async def test_opening_a_case_keeps_the_decision_and_refreshes_the_exports(lead, monkeypatch):
    await decided(lead)
    report.cache_report(SHA, dict(RESULT))

    async def enriched(row):
        return {**row, "final_risk_score": 90.0, "threat_correlation": {"available": True, "threat_score": 80}}

    monkeypatch.setattr(cases, "enrich_case_threat_intel", enriched)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        opened = (await client.get(f"/api/v1/cases/{SHA}")).json()
        assert opened["analyst_verdict"] == "FALSE_POSITIVE" and opened["status"] == "IN_REVIEW"
        rule = (await client.get(f"/api/v1/report/yara/{SHA}")).text
    assert 'risk_score = "90.0"' in rule, "the export must not use the score from before"


async def test_findings_are_stored_as_findings(lead):
    fields = {name: "x" for name, f in CodeFinding.model_fields.items() if f.is_required()}
    finding = CodeFinding(**{**fields, "title": "Weak cipher"})
    await db.save_case(SHA, {**RESULT, "code_findings": [finding], "seen": {"b", "a"}, "ratio": float("nan")})
    case = await db.get_case(SHA)
    assert case["code_findings"][0]["title"] == "Weak cipher"
    assert case["seen"] == ["a", "b"] and case["ratio"] is None


async def test_an_outage_does_not_erase_what_the_sources_said(monkeypatch):
    from app.services import case_intel_enrichment as enrichment

    async def nothing(**_):
        return {"available": False, "sources_queried": []}

    monkeypatch.setattr(enrichment, "correlate", nothing)
    monkeypatch.setattr(enrichment, "_get_otx_key", lambda: "new key")
    case = {"sha256": SHA, "threat_correlation": {"available": True, "sources_queried": ["VirusTotal"]}}
    assert await enrichment.enrich_case_threat_intel(case) is case
