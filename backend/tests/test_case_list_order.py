"""
The case list must sort on the server and agree with the case it opens.

A run that did not earn its score shows "No score, Incomplete" on its own page,
while the list showed its raw score and band.
"""

import os
import sys
from pathlib import Path

import pytest
import pytest_asyncio

os.environ.setdefault("JWT_SECRET_KEY", "test_secret_key_for_pytest_minimum_length_32")
os.environ.setdefault("SUDARSHAN_RATE_LIMIT_DISABLED", "true")

BACKEND = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND.parent / "shared"))
sys.path.insert(0, str(BACKEND))

from httpx import ASGITransport, AsyncClient  # noqa: E402

from app.auth.auth import get_current_user, require_analyst  # noqa: E402
from app.db import database as db  # noqa: E402
from app.db.migrations import run_migrations  # noqa: E402
from app.main import app  # noqa: E402

INCOMPLETE = {"verdict": "INCOMPLETE_EXERCISE", "execution_assertions": {"incomplete_exercise": True}}

# name, score, band, family, dynamic, day, extra
CASES = [
    ("beta", 9.5, "Safe", "Unknown", False, 1, {}),
    ("Alpha", 75.0, "High Risk", "SOVA", True, 2, {}),
    ("delta", 95.0, "Critical", "Anatsa", True, 3, {}),
    ("Carol", 34.9, "Suspicious", None, True, 4, INCOMPLETE),
    ("echo", 40.0, "Suspicious", "Unknown", False, 5, {}),
]


def sha(name):
    return name.encode().hex().ljust(64, "0")


@pytest_asyncio.fixture(loop_scope="session")
async def listed(fresh_database):
    for name, score, band, family, dynamic, day, extra in CASES:
        await db.save_case(sha(name), {
            "sha256": sha(name), "app_name": name, "package_name": f"com.{name}",
            "final_risk_score": score, "risk_band": band, "family_classification": family,
            "dynamic_available": dynamic, "created_at": f"2026-12-0{day}T00:00:00+00:00", **extra,
        })
    lead = {"id": 1, "role": "soc_lead", "username": "lead"}
    app.dependency_overrides[require_analyst] = lambda: lead
    app.dependency_overrides[get_current_user] = lambda: lead

    async def call(query="", path="/cases"):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            return await client.get(f"/api/v1{path}{query}")

    yield call
    app.dependency_overrides.pop(require_analyst, None)
    app.dependency_overrides.pop(get_current_user, None)


async def names(call, query=""):
    response = await call(query)
    assert response.status_code == 200, response.text
    return [c["app_name"] for c in response.json()["cases"]]


@pytest.mark.parametrize("query,expected", [
    ("", "echo Carol delta Alpha beta"),
    ("?sort=scanned&order=asc", "beta Alpha delta Carol echo"),
    ("?sort=application&order=asc", "Alpha beta Carol delta echo"),
    ("?sort=application&order=desc", "echo delta Carol beta Alpha"),
    # Carol has no score and no verdict to rank, so it is last either way.
    ("?sort=score&order=desc", "delta Alpha echo beta Carol"),
    ("?sort=score&order=asc", "beta echo Alpha delta Carol"),
    ("?sort=verdict&order=desc", "delta Alpha echo beta Carol"),
    ("?sort=verdict&order=asc", "beta echo Alpha delta Carol"),
    # Unclassified cases follow the named families, newest first.
    ("?sort=family&order=asc", "delta Alpha echo Carol beta"),
    ("?sort=family&order=desc", "Alpha delta echo Carol beta"),
    ("?sort=coverage&order=desc", "Carol delta Alpha echo beta"),
])
async def test_each_heading_sorts_every_case(listed, query, expected):
    assert await names(listed, query) == expected.split()


async def test_sorted_pages_join_up(listed):
    pages = [await names(listed, f"?sort=coverage&order=desc&limit=2&offset={o}") for o in (0, 2, 4)]
    assert sum(pages, []) == "Carol delta Alpha echo beta".split()


async def test_an_unknown_sort_is_refused(listed):
    assert (await listed("?sort=created_at;DROP TABLE cases")).status_code == 422
    assert (await listed("?sort=score&order=sideways")).status_code == 422


async def test_an_incomplete_case_is_listed_as_its_page_shows_it(listed):
    rows = {c["app_name"]: c["inconclusive"] for c in (await listed()).json()["cases"]}
    assert [name for name, flag in rows.items() if flag] == ["Carol"]
    assert (await listed(path=f"/cases/{sha('Carol')}")).json()["inconclusive"] is True


async def test_every_case_is_counted_under_exactly_one_band(listed):
    assert await names(listed, "?band=incomplete") == ["Carol"]
    assert await names(listed, "?band=suspicious") == ["echo"]
    totals = [
        (await listed(f"?band={band}")).json()["total"]
        for band in ("critical", "high risk", "suspicious", "safe", "incomplete")
    ]
    assert totals == [1, 1, 1, 1, 1]


@pytest.mark.parametrize("case,expected", [
    ({"verdict": "INCOMPLETE_EXERCISE"}, True),
    ({"execution_assertions": {"incomplete_exercise": True}}, True),
    ({"frs_breakdown": {"verdict_floored_for_incomplete_exercise": True}}, True),
    ({"frs_breakdown": {"verdict_floored_for_evasion": True}}, True),
    # These raise a band, but the score itself still stands.
    ({"frs_breakdown": {"verdict_floored_for_visibility": True}}, False),
    ({"frs_breakdown": {"verdict_floored_for_static_evidence": True}}, False),
    ({"verdict": "Safe", "execution_assertions": None, "frs_breakdown": None}, False),
])
def test_the_same_signals_as_the_case_page(case, expected):
    assert db.is_inconclusive(case) is expected


async def test_a_rerun_that_completes_clears_the_flag(listed):
    await db.save_case(sha("Carol"), {"app_name": "Carol", "risk_band": "Safe", "final_risk_score": 5.0})
    assert await names(listed, "?band=incomplete") == []


async def test_cases_stored_before_the_column_are_marked_on_upgrade(fresh_database):
    evasive = {"frs_breakdown": {"verdict_floored_for_evasion": True}}
    for name, extra in (("old", INCOMPLETE), ("evasive", evasive), ("fine", {}), ("broken", {})):
        await db.save_case(sha(name), {"app_name": name, "risk_band": "Suspicious", **extra})
    async with db.connect() as conn:
        await conn.execute("UPDATE cases SET raw_result = ? WHERE app_name = 'broken'", ("{not json",))
        await conn.execute("ALTER TABLE cases DROP COLUMN inconclusive")
        await conn.execute("DELETE FROM schema_migrations WHERE version = '0012_cases_inconclusive'")
        await conn.commit()
        assert await run_migrations(conn) == ["0012_cases_inconclusive"]
    _, rows = await db.list_case_summaries()
    assert {r["app_name"] for r in rows if r["inconclusive"]} == {"old", "evasive"}


async def test_batch_totals_count_each_finished_app_once(listed):
    owner = await db.create_user("batch_owner", "not-a-hash", role="analyst")
    # Carol's run was incomplete, and b2 has not reached echo yet.
    jobs = {"b1": ["Alpha", "delta", "Carol"], "b2": ["Alpha", "beta", "echo"], "empty": []}
    for batch_id, apps in jobs.items():
        await db.create_batch(batch_id=batch_id, created_by=owner, total_jobs=len(apps))
        for position, name in enumerate(apps):
            job_id = f"{batch_id}-{name}"
            await db.create_batch_job({
                "job_id": job_id, "batch_id": batch_id, "filename": f"{name}.apk", "sha256": sha(name),
                "queue_position": position, "created_at": "2026-12-30T00:00:00+00:00", "temp_path": "x",
            })
            if job_id != "b2-echo":  # still waiting
                await db.update_batch_job(job_id, {"status": "COMPLETED", "case_sha256": sha(name)})

    fields = ("critical_count", "high_risk_count", "suspicious_count", "safe_count", "incomplete_count")
    expected = {"b1": [1, 1, 0, 0, 1], "b2": [0, 1, 0, 1, 0], "empty": [0, 0, 0, 0, 0]}
    batches = (await listed(path="/batches")).json()["batches"]
    assert {b["batch_id"]: [b[f] for f in fields] for b in batches} == expected
    detail = (await listed(path="/batches/b1")).json()
    assert [detail[f] for f in fields] == expected["b1"]
