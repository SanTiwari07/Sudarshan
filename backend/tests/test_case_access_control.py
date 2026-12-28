"""
One analyst must not reach another analyst's work.

The case list and case page were already scoped to the owner. The exports, the
notes, the assistant and the job routes were not, and a hash lookup took any
prefix (or a SQL wildcard) and returned the first case it matched.
"""

import itertools
import os
import sqlite3
import sys
import uuid
from pathlib import Path

import pytest
import pytest_asyncio

os.environ.setdefault("JWT_SECRET_KEY", "test_secret_key_for_pytest_minimum_length_32")
os.environ.setdefault("SUDARSHAN_RATE_LIMIT_DISABLED", "true")

BACKEND = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND.parent / "shared"))
sys.path.insert(0, str(BACKEND))

from httpx import ASGITransport, AsyncClient  # noqa: E402

from app.auth.auth import get_current_user, require_analyst, require_soc_lead  # noqa: E402
from app.db import database as db  # noqa: E402
from app.main import app  # noqa: E402
from app.routes import report as report_routes  # noqa: E402
from app.routes import upload as upload_routes  # noqa: E402

# Ids are filled in by the fixture: a case may only name an existing user.
OWNER = {"role": "analyst", "username": "owner"}
OTHER = {"role": "analyst", "username": "other"}
LEAD = {"role": "soc_lead", "username": "lead"}

SHA = "ab12cd34" + "0f" * 28


@pytest_asyncio.fixture(loop_scope="session")
async def as_user(fresh_database):
    report_routes._report_cache.clear()
    for user in (OWNER, OTHER, LEAD):
        user["id"] = await db.create_user(user["username"], "not-a-hash", role=user["role"])
    await db.save_case(
        SHA,
        {
            "sha256": SHA,
            "package_name": "com.example.owned",
            "family_classification": "Unknown",
            "final_risk_score": 12.0,
            "risk_band": "Safe",
            "hardcoded_urls_ips": ["http://owned.example/x"],
            "dynamic_analysis": {"available": False, "dynamic_status": "NOT_STARTED"},
        },
        analyst_id=OWNER["id"],
    )

    async def call(user, method, path, **kwargs):
        app.dependency_overrides[require_analyst] = lambda: user
        app.dependency_overrides[get_current_user] = lambda: user
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            prefix = "/api" if path.startswith("/runtime/") else "/api/v1"
            return await client.request(method, prefix + path, **kwargs)

    yield call
    app.dependency_overrides.pop(require_analyst, None)
    app.dependency_overrides.pop(get_current_user, None)
    app.dependency_overrides.pop(require_soc_lead, None)
    report_routes._report_cache.clear()


EXPORTS = ["html", "pdf", "stix", "iocs", "iocs-txt", "yara", "suricata", "snort", "mitre", "technical-pdf"]


@pytest.mark.parametrize("kind", EXPORTS)
async def test_exports_belong_to_the_owner(as_user, kind):
    path = f"/report/{kind}/{SHA}"
    assert (await as_user(OWNER, "GET", path)).status_code == 200
    # The owner's export has now filled the hot cache, which carries no owner.
    assert (await as_user(OTHER, "GET", path)).status_code == 404
    assert (await as_user(LEAD, "GET", path)).status_code == 200


async def test_notes_and_conversation_belong_to_the_owner(as_user):
    notes, chat = f"/cases/{SHA}/notes", f"/chat/history/{SHA}"
    assert (await as_user(OWNER, "POST", notes, json={"text": "mine"})).status_code == 200
    assert (await as_user(OTHER, "GET", notes)).status_code == 404
    assert (await as_user(OTHER, "POST", notes, json={"text": "planted"})).status_code == 404
    assert (await as_user(OTHER, "GET", chat)).status_code == 404
    assert (await as_user(OTHER, "DELETE", chat)).status_code == 404
    assert (
        await as_user(OTHER, "POST", "/chat/stream", json={"sha256": SHA, "question": "what is it?"})
    ).status_code == 404
    refused = await as_user(OTHER, "POST", "/chat", json={"sha256": SHA, "question": "what is it?"})
    assert refused.json()["source"] == "not_found"
    assert (await as_user(OWNER, "GET", chat)).status_code == 200
    listed = (await as_user(LEAD, "GET", notes)).json()["notes"]
    assert [n["text"] for n in listed] == ["mine"]


async def test_an_analyst_who_submitted_the_same_app_keeps_access(as_user):
    await db.upsert_analysis_job({
        "job_id": str(uuid.uuid4()), "status": "queued", "sha256": SHA,
        "analyst_id": OTHER["id"], "queued_at": "2026-01-01T00:00:00+00:00",
    })
    assert (await as_user(OTHER, "GET", f"/report/iocs/{SHA}")).status_code == 200


async def test_an_assigned_case_is_open_to_its_analyst_until_it_is_taken_back(as_user):
    paths = [f"/cases/{SHA}", f"/cases/{SHA}/notes", f"/chat/history/{SHA}", f"/report/iocs/{SHA}"]

    async def seen():
        codes = {(await as_user(OTHER, "GET", path)).status_code for path in paths}
        listed = (await as_user(OTHER, "GET", "/cases")).json()
        assert await db.count_cases(analyst_id=OTHER["id"]) == listed["total"]
        assert (await db.filter_visible_case_ids(OTHER["id"], [SHA]) == {SHA}) == bool(listed["total"])
        return codes, listed["total"]

    assert await seen() == ({404}, 0)
    app.dependency_overrides[require_soc_lead] = lambda: LEAD
    assert (await as_user(LEAD, "PATCH", f"/cases/{SHA}/assign", json={"assigned_to": OTHER["id"]})).status_code == 200
    assert await seen() == ({200}, 1)
    assert (await as_user(OTHER, "POST", f"/cases/{SHA}/notes", json={"text": "looked"})).status_code == 200
    assert (await as_user(OWNER, "GET", f"/cases/{SHA}")).status_code == 200
    assert (await as_user(LEAD, "PATCH", f"/cases/{SHA}/assign", json={"assigned_to": None})).status_code == 200
    assert await seen() == ({404}, 0)


@pytest.mark.parametrize("ref", ["%25", "_", "a", "ab12cd3", "%25" * 8, "ab12cd3_", "ab12cd34%25"])
async def test_a_wildcard_or_short_prefix_names_no_case(as_user, ref):
    for path in (f"/report/iocs/{ref}", f"/cases/{ref}", f"/cases/{ref}/notes"):
        assert (await as_user(LEAD, "GET", path)).status_code == 404, path


async def test_a_prefix_works_only_while_it_is_unambiguous(as_user):
    found = await as_user(OWNER, "GET", f"/report/iocs/{SHA[:12]}")
    assert found.status_code == 200
    assert f"sha256,{SHA}," in found.text, "the export must name the whole hash"
    assert set(report_routes._report_cache) == {SHA}, "cached under the whole hash only"

    await db.save_case(SHA[:12] + "e" * 52, {"package_name": "com.example.twin"}, analyst_id=OWNER["id"])
    assert (await as_user(OWNER, "GET", f"/report/iocs/{SHA[:12]}")).status_code == 404
    assert (await as_user(OWNER, "GET", f"/report/iocs/{SHA}")).status_code == 200


async def test_jobs_belong_to_the_analyst_who_started_them(as_user):
    job = str(uuid.uuid4())
    await db.upsert_analysis_job({
        "job_id": job, "status": "queued", "sha256": "c" * 64,
        "analyst_id": OWNER["id"], "queued_at": "2026-01-01T00:00:00+00:00",
    })
    assert (await as_user(OTHER, "GET", f"/status/{job}")).status_code == 404
    assert (await as_user(OTHER, "POST", f"/analyze/cancel/{job}")).status_code == 404
    assert (await as_user(OWNER, "GET", f"/status/{job}")).status_code == 200
    assert (await as_user(LEAD, "GET", f"/status/{job}")).status_code == 200


RUNNING = "d" * 64


@pytest.fixture
def running(monkeypatch):
    """The owner's app is being analysed, so there is no case for it yet."""
    from app.routes import runtime_api
    from app.services.resilience_events import EVT_EXECUTION_ASSERTION_UPDATED, hub
    from sudarshan_core.engines import pipeline_state

    async def start():
        await db.upsert_analysis_job({
            "job_id": "job-owner", "status": "processing", "sha256": RUNNING,
            "analyst_id": OWNER["id"], "queued_at": "2026-01-01T00:00:00+00:00",
        })
        await hub.publish(EVT_EXECUTION_ASSERTION_UPDATED, RUNNING, {"secret": 1})

    async def evidence(case_id=None, **_):
        return [{"severity": "HIGH", "case": case_id}] if case_id else []

    hub._history.clear()
    monkeypatch.setattr(pipeline_state, "_ACTIVE_TRACKERS", {})
    monkeypatch.setattr(runtime_api, "_ACTIVE_TRACKERS", pipeline_state._ACTIVE_TRACKERS)
    monkeypatch.setattr(runtime_api, "_recent_events", [{"case_id": RUNNING, "category": "sms"}])
    monkeypatch.setattr(runtime_api, "_hook_registry", {"sendSMS": {"installed": True, "fired": 3, "errors": 1}})
    monkeypatch.setitem(runtime_api._pipeline_metrics, "events_total", 7)
    monkeypatch.setattr(runtime_api, "load_evidence_records_async", evidence)
    pipeline_state.get_tracker(RUNNING, "com.example.running").hook_exceptions.append({"hook": "sendSMS"})
    yield start
    hub._history.clear()


@pytest.mark.parametrize("sha", [SHA, RUNNING, RUNNING.upper()])
@pytest.mark.parametrize("method, path", [
    ("GET", "/analysis/{}/events"),
    ("GET", "/analysis/{}/checkpoint"),
    ("POST", "/analysis/{}/checkpoint/restore"),
    ("POST", "/analysis/{}/assertions"),
    ("POST", "/analysis/{}/time-warp"),
    ("POST", "/analysis/{}/seed-persona"),
    ("POST", "/analysis/{}/autonomous-anti-evasion"),
    ("GET", "/sandbox/debug/{}"),
    ("GET", "/runtime/evidence?case_id={}"),
    ("GET", "/runtime/hooks?case_id={}"),
    ("GET", "/runtime/pipeline?case_id={}"),
    ("GET", "/runtime/diagnostics?case_id={}"),
])
async def test_live_views_of_an_analysis_belong_to_the_owner(as_user, running, method, path, sha):
    await running()
    body = {"json": {}} if method == "POST" else {}
    assert (await as_user(OTHER, method, path.format(sha), **body)).status_code == 404


async def test_the_owner_and_the_lead_follow_a_running_analysis(as_user, running):
    await running()
    for user, sha in itertools.product((OWNER, LEAD), (RUNNING, RUNNING.upper())):
        assert (await as_user(user, "GET", f"/analysis/{sha}/events")).json()["events"]
        assert (await as_user(user, "GET", f"/runtime/evidence?case_id={sha}")).json()["evidence"]
        assert (await as_user(user, "GET", f"/runtime/pipeline?case_id={sha}")).json()["pipelines"]
        assert (await as_user(user, "GET", f"/sandbox/debug/{sha}")).status_code == 200
    assert (await as_user(OWNER, "GET", "/runtime/hooks")).json()["hooks_with_errors"] == 1


async def test_shared_counters_are_for_the_lead_only(as_user, running):
    await running()
    hooks = (await as_user(OTHER, "GET", "/runtime/hooks")).json()
    metrics = (await as_user(OTHER, "GET", "/runtime/metrics")).json()
    events = (await as_user(OTHER, "GET", "/runtime/events")).json()
    assert hooks["hooks"] == {}
    assert metrics["events"]["generated"] == metrics["hooks"]["total_registered"] == 0
    assert metrics["events"]["buffer_size"] == events["total_in_buffer"] == 0
    assert (await as_user(LEAD, "GET", "/runtime/metrics")).json()["events"]["generated"] == 7


async def test_a_case_nobody_owns_is_for_the_lead_only(as_user):
    sha = "e" * 64
    await db.save_case(sha, {"package_name": "com.example.orphan"}, analyst_id=None)
    assert (await as_user(OTHER, "GET", f"/cases/{sha}")).status_code == 404
    assert (await as_user(LEAD, "GET", f"/cases/{sha}")).status_code == 200


async def test_a_hash_in_capitals_names_the_same_case(as_user):
    assert (await as_user(OWNER, "GET", f"/cases/{SHA.upper()}")).status_code == 200
    assert (await as_user(OTHER, "GET", f"/cases/{SHA.upper()}")).status_code == 404


async def test_a_discovery_session_belongs_to_who_started_it(as_user, tmp_path, monkeypatch):
    from app.services.discovery.models import CandidateStatus, DiscoveryCandidate, DiscoverySession

    apk = tmp_path / "found.apk"
    apk.write_bytes(b"PK")
    # Without these sqlite3 refuses a date for a text column, as PostgreSQL does.
    for kind in list(sqlite3.adapters):
        monkeypatch.delitem(sqlite3.adapters, kind)
    session = DiscoverySession(target_url="https://x.example", domain="x.example", created_by=OWNER["id"])
    await db.save_discovery_session(session.model_dump())
    candidate = DiscoveryCandidate(
        session_id=session.id, source_url="https://x.example", discovery_url="https://x.example/a.apk",
        source_type="html", validation_status=CandidateStatus.VALID_APK, sha256=SHA, storage_path=str(apk),
    )
    await db.save_discovery_candidate(candidate.model_dump())
    session.add_log("saved again")
    await db.save_discovery_session(session.model_dump())

    base = f"/discovery/{session.id}"
    analyze = {"json": {"candidate_id": candidate.id}}
    assert (await as_user(OTHER, "GET", f"{base}/status")).status_code == 404
    assert (await as_user(OTHER, "GET", f"{base}/results")).status_code == 404
    assert (await as_user(OTHER, "POST", f"{base}/analyze", **analyze)).status_code == 404
    assert (await as_user(OTHER, "GET", f"/cases/{SHA}")).status_code == 404
    assert (await as_user(OWNER, "GET", f"{base}/status")).json()["progress_logs"] == ["saved again"]
    assert len((await as_user(LEAD, "GET", f"{base}/results")).json()["candidates"]) == 1

    # The workers read the app from the shared storage, not from this machine.
    stored = []

    async def store(path, sha256, size):
        stored.append((path, sha256, size))
        return f"apks/{sha256}.apk"

    monkeypatch.setattr(upload_routes, "store_apk", store)
    assert (await as_user(OWNER, "POST", f"{base}/analyze", **analyze)).status_code == 200
    assert stored == [(str(apk), SHA, 2)]
