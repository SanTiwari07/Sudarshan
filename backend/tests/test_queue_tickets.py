"""
Requests, and the analyses they share.

Uploads of the same app share one run. Each upload keeps its own ticket, and a
ticket has to end when the run does: tickets count towards the queue limit.
"""

import asyncio
import os
import sys
import uuid
from pathlib import Path

import pytest
import pytest_asyncio

os.environ.setdefault("JWT_SECRET_KEY", "test_secret_key_for_pytest_minimum_length_32")
BACKEND = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND.parent / "shared"))
sys.path.insert(0, str(BACKEND))

from app.db import artifact_metadata  # noqa: E402
from app.db import database as db  # noqa: E402
from app.routes import upload  # noqa: E402
from app.workers import durable_queue as queue  # noqa: E402

SHA = "d" * 64


@pytest_asyncio.fixture(loop_scope="session")
async def service(tmp_path, monkeypatch):
    monkeypatch.setenv("SUDARSHAN_DB_PATH", str(tmp_path / "queue.db"))
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.setattr(queue, "_wake_event", asyncio.Event())
    monkeypatch.setattr(queue, "_last_settled", 0.0)
    queue._pending_objects.clear()
    await db.init_db()
    runs = []

    async def pipeline(**kwargs):
        runs.append(kwargs)
        await release.wait()
        return {"answer": len(runs)}

    class Response(dict):
        def model_dump(self):
            return dict(self)

    async def stored(_):
        return {"object_key": f"apks/{SHA}.apk"}

    monkeypatch.setattr(artifact_metadata, "get_artifact", stored)
    release = asyncio.Event()
    monkeypatch.setattr(upload, "_run_analysis_pipeline", pipeline)
    monkeypatch.setattr(upload, "_build_response", lambda raw, job_id=None: Response(raw))
    service = type("Service", (), {"runs": runs, "release": release})
    yield service
    release.set()
    if queue._worker_tasks:
        await asyncio.wait_for(queue.stop_workers(), 10)
        queue._worker_tasks = []


async def submit(analyst=None, sha=SHA, **kwargs):
    job = str(uuid.uuid4())
    await queue.enqueue(job, f"apks/{sha}.apk", "a.apk", sha, analyst_id=analyst, **kwargs)
    return job


async def until(check, seconds=10):
    for _ in range(int(seconds / 0.02)):
        if await check():
            return
        await asyncio.sleep(0.02)
    pytest.fail("timed out")


async def status(job):
    return (await queue.get_job(job))["status"]


async def ended(job):
    return await status(job) in ("done", "failed", "cancelled")


async def test_finished_jobs_give_their_place_back(service):
    service.release.set()
    await queue.start_workers()
    jobs = [await submit(sha=f"{i:064x}") for i in range(4)]
    for job in jobs:
        await until(lambda job=job: ended(job))
    assert await db.count_pending_jobs() == 0
    assert await db.reserve_job_slot_atomically("next", 1, 1000, max_queue=1) == "OK"


async def test_a_failed_run_ends_its_tickets_too(service, monkeypatch):
    async def broken(**kwargs):
        raise RuntimeError("engine is gone")

    monkeypatch.setattr(upload, "_run_analysis_pipeline", broken)
    await queue.start_workers()
    job = await submit()
    await until(lambda: ended(job))
    found = await queue.get_job(job)
    assert (found["status"], found["error"]) == ("failed", "engine is gone")
    assert await db.count_pending_jobs() == 0


async def test_uploads_of_one_app_at_the_same_time_run_it_once(service):
    await queue.start_workers()
    jobs = await asyncio.gather(*(submit() for _ in range(8)))
    await until(lambda: asyncio.sleep(0, bool(service.runs)))
    late = await submit()
    service.release.set()
    for job in [*jobs, late]:
        await until(lambda job=job: ended(job))
        assert (await queue.get_job(job))["result"] == {"answer": 1}
    assert len(service.runs) == 1


async def test_a_new_upload_does_not_reopen_a_finished_job(service):
    service.release.set()
    await queue.start_workers()
    first = await submit()
    await until(lambda: ended(first))
    service.release.clear()
    second = await submit()
    await until(lambda: asyncio.sleep(0, len(service.runs) == 2))
    before = await queue.get_job(first)
    assert before["status"] == "done" and before["result"] == {"answer": 1}
    assert await status(second) in ("queued", "processing")
    service.release.set()
    await until(lambda: ended(second))
    assert (await queue.get_job(second))["result"] == {"answer": 2}


async def test_cancelling_leaves_the_run_to_the_others_waiting_for_it(service):
    await queue.start_workers()
    mine, theirs = await submit(), await submit()
    await until(lambda: asyncio.sleep(0, bool(service.runs)))
    assert await queue.cancel_job(mine)
    assert await status(mine) == "cancelled"
    assert await status(theirs) == "processing"
    service.release.set()
    await until(lambda: ended(theirs))
    assert await status(theirs) == "done"
    assert await status(mine) == "cancelled"
    assert not await queue.cancel_job(theirs), "a finished job cannot be cancelled"


async def test_the_last_one_to_cancel_stops_the_run(service):
    await queue.start_workers()
    jobs = [await submit(), await submit()]
    await until(lambda: asyncio.sleep(0, bool(service.runs)))
    for job in jobs:
        assert await queue.cancel_job(job)
    await until(lambda: asyncio.sleep(0, not queue._active_tasks))
    assert await db.count_pending_jobs() == 0
    again = await submit()
    service.release.set()
    await until(lambda: ended(again))
    assert await status(again) == "done"


async def test_stopping_the_service_puts_the_run_back(service):
    await queue.start_workers()
    job = await submit()
    await until(lambda: asyncio.sleep(0, bool(service.runs)))
    await asyncio.wait_for(queue.stop_workers(), 10)
    assert await status(job) == "queued"
    service.release.set()
    await queue.start_workers()
    await until(lambda: ended(job))
    assert await status(job) == "done"


async def test_a_worker_that_lost_the_run_cannot_end_it(service):
    job = await submit()
    fingerprint = queue.get_analysis_fingerprint(SHA)
    await db.claim_next_canonical_job("slow", lease_seconds=-1)
    await db.claim_next_canonical_job("second", lease_seconds=60)
    assert not await db.finish_canonical_analysis(fingerprint, "FAILED", claimed_by="slow", error="late")
    assert await status(job) == "processing"
    assert await db.finish_canonical_analysis(fingerprint, "COMPLETED", claimed_by="second", result={"a": 1})
    assert (await queue.get_job(job))["result"] == {"a": 1}


async def test_an_app_that_kills_the_worker_is_given_up_on(service):
    job = await submit()
    for _ in range(3):
        assert await db.claim_next_canonical_job("w", lease_seconds=-1)
    assert await db.claim_next_canonical_job("w", lease_seconds=-1) is None
    assert await db.settle_abandoned_jobs() == 1
    found = await queue.get_job(job)
    assert found["status"] == "failed" and "every attempt" in found["error"]


async def test_slots_held_by_earlier_versions_are_freed(service):
    job = await submit()
    async with db.connect() as conn:
        await conn.execute("UPDATE canonical_analyses SET status='COMPLETED'")
        await conn.execute(
            "INSERT INTO analysis_jobs (job_id, status, queued_at) VALUES "
            "('cut-off', 'UPLOADING', '2020-01-01T00:00:00+00:00'),"
            "('arriving', 'UPLOADING', '2999-01-01T00:00:00+00:00')"
        )
        await conn.commit()
    assert await db.settle_abandoned_jobs() == 2
    assert await status(job) == "done"


async def test_a_static_only_request_stays_static_after_a_restart(service):
    job = await submit(skip_dynamic=True)
    queue._pending_objects.clear()  # what a restart does
    service.release.set()
    await queue.start_workers()
    await until(lambda: ended(job))
    assert service.runs[0]["skip_dynamic"] is True


async def test_storing_the_same_app_again_never_empties_the_file(tmp_path):
    from sudarshan_core.storage.artifact_storage import LocalArtifactStorage

    source = tmp_path / "upload.apk"
    source.write_bytes(b"PK" + b"x" * 5_000_000)
    storage = LocalArtifactStorage(str(tmp_path / "store"))
    await storage.put_file(str(source), "apks/a.apk")
    stored = tmp_path / "store" / "apks" / "a.apk"
    sizes = set()

    async def watch():
        while True:
            sizes.add(stored.stat().st_size)
            await asyncio.sleep(0)

    watcher = asyncio.create_task(watch())
    with stored.open("rb"):
        await storage.put_file(str(source), "apks/a.apk")
    for _ in range(10):
        await storage.put_file(str(source), "apks/a.apk")
    watcher.cancel()
    assert sizes == {source.stat().st_size}
    assert [p.name for p in stored.parent.iterdir()] == ["a.apk"]
