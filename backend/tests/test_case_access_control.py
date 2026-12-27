"""
One analyst must not reach another analyst's work.

The case list and case page were already scoped to the owner. The exports, the
notes, the assistant and the job routes were not, and a hash lookup took any
prefix (or a SQL wildcard) and returned the first case it matched.
"""

import os
import sys
import uuid
from pathlib import Path

import pytest

os.environ.setdefault("JWT_SECRET_KEY", "test_secret_key_for_pytest_minimum_length_32")
os.environ.setdefault("SUDARSHAN_RATE_LIMIT_DISABLED", "true")

BACKEND = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND.parent / "shared"))
sys.path.insert(0, str(BACKEND))

from httpx import ASGITransport, AsyncClient  # noqa: E402

from app.auth.auth import require_analyst, require_soc_lead  # noqa: E402
from app.db import database as db  # noqa: E402
from app.main import app  # noqa: E402
from app.routes import report as report_routes  # noqa: E402

# Ids are filled in by the fixture: a case may only name an existing user.
OWNER = {"role": "analyst", "username": "owner"}
OTHER = {"role": "analyst", "username": "other"}
LEAD = {"role": "soc_lead", "username": "lead"}

SHA = "ab12cd34" + "0f" * 28


@pytest.fixture
async def as_user(tmp_path, monkeypatch):
    monkeypatch.setenv("SUDARSHAN_DB_PATH", str(tmp_path / "access.db"))
    monkeypatch.delenv("DATABASE_URL", raising=False)
    report_routes._report_cache.clear()
    await db.init_db()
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
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            return await client.request(method, f"/api/v1{path}", **kwargs)

    yield call
    app.dependency_overrides.pop(require_analyst, None)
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
