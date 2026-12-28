import asyncio
import logging
import os
import time
import uuid
import sudarshan_core
from datetime import datetime, timezone
from typing import Any, Dict, Optional, List

from app.db.database import (
    get_canonical_analysis,
    update_canonical_analysis,
    get_analysis_jobs_by_canonical,
    claim_next_canonical_job,
    heartbeat_canonical_job,
    load_analysis_job,
    queue_analysis,
    finish_canonical_analysis,
    cancel_analysis_ticket,
    requeue_runs_of_worker,
    settle_abandoned_jobs,
    SETTLED_JOB,
)

logger = logging.getLogger(__name__)

ANALYSIS_WORKERS = int(os.getenv("STATIC_MAX_CONCURRENCY", os.getenv("ANALYSIS_WORKERS", "5")))
LEASE_SECONDS = int(os.getenv("JOB_LEASE_SECONDS", "900"))  # 15 minutes
HEARTBEAT_SECONDS = int(os.getenv("JOB_HEARTBEAT_SECONDS", "60"))

_wake_event: asyncio.Event = asyncio.Event()

def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()

def get_analysis_fingerprint(sha256_hash: str, skip_dynamic: bool = False) -> str:
    from sudarshan_core.sandbox.config import load_sandbox_config
    config = load_sandbox_config()
    mobsf_on = os.getenv("SUDARSHAN_ENABLE_MOBSF", "").strip().lower() in ("1", "true", "yes", "on")
    default_mode = "mobsf" if mobsf_on else "androguard"
    mode = os.getenv("SUDARSHAN_ANALYSIS_MODE", default_mode).lower()
    prefix = "nodyn-" if skip_dynamic else ""
    return f"{prefix}{sha256_hash}-v{sudarshan_core.__version__}-{mode}-f{config.frida_version}"

# ─── Public API (Compatible with old analysis_queue) ─────────────────────────

def create_job(sha256_hash: Optional[str] = None, analyst_id: Optional[int] = None) -> str:
    """Create a new job ID. It's a stub to keep upload.py/batch_worker.py happy."""
    job_id = str(uuid.uuid4())
    return job_id

async def persist_job(job_id: str) -> None:
    """Stub. All persistence is now driven directly by enqueue or the worker."""
    pass

async def enqueue(
    job_id: str,
    object_key: str,
    filename: str,
    sha256_hash: str,
    analyst_id: Optional[int] = None,
    skip_dynamic: bool = False,
    force: bool = True,
) -> None:
    fingerprint = get_analysis_fingerprint(sha256_hash, skip_dynamic)

    # Before the database knows of it, so a worker that claims it at once finds
    # the file. It stays when this ticket joins a run: that run may have been
    # queued by another request a moment ago and not be claimed yet.
    _pending_objects[fingerprint] = (object_key, filename)
    queued = await queue_analysis(
        {
            "job_id": job_id,
            "status": "queued",
            "sha256": sha256_hash,
            "analyst_id": analyst_id,
            "queued_at": _now_iso(),
            "canonical_fingerprint": fingerprint,
        },
        force=force,
    )
    if queued:
        logger.info(f"[Queue] Queued {fingerprint} for job {job_id}")
    else:
        logger.info(f"[Queue] Job {job_id} joins {fingerprint}")
    # Also after joining: this write held the run's row for a moment, and a
    # Postgres worker that looks for work then skips it and goes back to sleep.
    _wake_event.set()

async def _stored_result(fingerprint: str) -> Optional[Dict[str, Any]]:
    canonical = await get_canonical_analysis(fingerprint)
    return canonical.get("result") if canonical else None


async def get_job(job_id: str) -> Optional[Dict[str, Any]]:
    job = await load_analysis_job(job_id)
    if not job:
        return None
        
    fingerprint = job.get("canonical_fingerprint")
    if fingerprint:
        canonical = await get_canonical_analysis(fingerprint, with_result=False)
        if canonical:
            if job.get("status") in SETTLED_JOB:
                # A later upload of the same app may have started the run again.
                # This request already has its answer.
                job["status"] = {"COMPLETED": "done"}.get(job["status"], job["status"].lower())
                job["progress_pct"] = 100 if job["status"] == "done" else 0
                job["pipeline_stage"] = "COMPLETED" if job["status"] == "done" else ""
                if job["status"] == "done" and job.get("result") is None:
                    job["result"] = await _stored_result(fingerprint)
                return job

            job["status"] = canonical.get("status", job.get("status"))
            if job["status"] == "PROCESSING":
                job["status"] = "processing"
            elif job["status"] == "COMPLETED":
                job["status"] = "done"
            elif job["status"] == "FAILED":
                job["status"] = "failed"
            elif job["status"] == "CANCELLED":
                job["status"] = "cancelled"
            elif job["status"] == "QUEUED":
                job["status"] = "queued"
                
            job["progress_pct"] = canonical.get("progress_pct", 0)
            job["pipeline_stage"] = canonical.get("current_stage", "")
            job["error"] = canonical.get("error")
            if job["status"] == "done":
                job["result"] = await _stored_result(fingerprint)
            
            # Merge active telemetry if it's currently processing on THIS node
            live_telemetry = _active_telemetry.get(fingerprint)
            if live_telemetry:
                job.update({k: v for k, v in live_telemetry.items() if k != "job_id"})
                
    return job

async def cancel_job(job_id: str) -> bool:
    cancelled, claim = await cancel_analysis_ticket(job_id)
    if not claim:
        return cancelled

    # If another node runs it, that node's next heartbeat stops it.
    task = _active_tasks.get(claim)
    if task and not task.done():
        task.cancel()
        try:
            await asyncio.wait_for(asyncio.shield(task), timeout=1.0)
        except (asyncio.CancelledError, asyncio.TimeoutError, Exception):
            pass
            
    return True

def update_job_pipeline(fingerprint: str, snapshot: Dict[str, Any]) -> None:
    # fingerprint is passed via job_id parameter from upload.py
    _active_telemetry[fingerprint] = snapshot
    
    # We shouldn't do async DB calls directly in a sync callback, 
    # but we can schedule it. However, the telemetry is fine in memory 
    # and will be retrieved by get_job(). If we crash, we lose the exact pct, 
    # which is fine, it will restart anyway.
    
    # Let's fire and forget a DB update just to keep the DB partially fresh
    try:
        loop = asyncio.get_running_loop()
        loop.create_task(update_canonical_analysis(fingerprint, {
            "progress_pct": snapshot.get("progress_pct", 0),
            "current_stage": snapshot.get("pipeline_stage", "")
        }))
    except RuntimeError:
        pass

# We will provide an async version of update_job_pipeline for the worker to use locally
async def update_pipeline_telemetry(fingerprint: str, snapshot: Dict[str, Any]) -> None:
    _active_telemetry[fingerprint] = snapshot
    # Periodically flush progress to database
    await update_canonical_analysis(fingerprint, {
        "progress_pct": snapshot.get("progress_pct", 0),
        "current_stage": snapshot.get("pipeline_stage", "")
    })

# ─── Worker Internals ────────────────────────────────────────────────────────

_pending_objects: Dict[str, tuple] = {}
#: By fingerprint, worker and time of the claim: the next run of the same app
#: has the same fingerprint.
_active_tasks: Dict[tuple, asyncio.Task] = {}
_active_telemetry: Dict[str, Dict[str, Any]] = {}

async def _still_held(fingerprint: str, worker_id: str) -> bool:
    try:
        return await heartbeat_canonical_job(fingerprint, worker_id, LEASE_SECONDS)
    except Exception as e:  # No answer. The heartbeat of the run asks again.
        logger.warning(f"[DurableQueue] Could not check {fingerprint} before its start: {e}")
        return True


async def _heartbeat_task(claim: tuple, task: asyncio.Task):
    """Keep the lease of a run, and stop the run once this worker has lost it."""
    fingerprint, worker_id, _ = claim
    consecutive_failures = 0
    max_failures = (LEASE_SECONDS // HEARTBEAT_SECONDS) - 1
    if max_failures < 1:
        max_failures = 1
        
    while True:
        try:
            await asyncio.sleep(HEARTBEAT_SECONDS)
            if not await heartbeat_canonical_job(fingerprint, worker_id, LEASE_SECONDS):
                logger.warning(f"[DurableQueue] {fingerprint} is no longer held by {worker_id}. Stopping it here.")
                task.cancel()
                break
            consecutive_failures = 0
        except asyncio.CancelledError:
            break
        except Exception as e:
            consecutive_failures += 1
            logger.warning(f"[DurableQueue] Heartbeat failed for {fingerprint} ({consecutive_failures}/{max_failures}): {e}")
            if consecutive_failures >= max_failures:
                logger.error(f"[DurableQueue] Heartbeat failed too many times for {fingerprint}. Cancelling local execution to prevent split-brain.")
                task.cancel()
                break

_last_settled = 0.0


async def _settle_now_and_then() -> None:
    """One idle worker sweeps at most every 30 seconds, not all of them every time."""
    global _last_settled
    if time.monotonic() - _last_settled < 30 and _last_settled:
        return
    _last_settled = time.monotonic()
    settled = await settle_abandoned_jobs()
    if settled:
        logger.info("[DurableQueue] Released %d job(s) nothing was going to finish", settled)


async def _worker(worker_id: str):
    logger.info(f"[DurableQueue] Worker {worker_id} started")
    
    while True:
        try:
            # 1. Atomic DB claim
            canonical = await claim_next_canonical_job(worker_id, LEASE_SECONDS)
            
            if not canonical:
                await _settle_now_and_then()
                # Sleep until woken up by enqueue() or a periodic interval (to check for expired leases)
                try:
                    await asyncio.wait_for(_wake_event.wait(), timeout=30.0)
                except asyncio.TimeoutError:
                    pass
                _wake_event.clear()
                continue
                
            fingerprint = canonical["fingerprint"]
            sha256 = canonical["sha256"]
            
            logger.info(f"[DurableQueue] Worker {worker_id} claimed analysis {fingerprint}")
            
            # Find the file payload.
            file_info = _pending_objects.pop(fingerprint, None)
            # Part of the fingerprint, so it survives a restart. It was read from
            # a column that does not exist, and a static-only request that was
            # picked up again ran the app in the sandbox.
            skip_dynamic = fingerprint.startswith("nodyn-")
            if not file_info:
                from app.db.artifact_metadata import get_artifact
                art = await get_artifact(f"apk_{sha256}")
                if art:
                    file_info = (art["object_key"], f"{sha256}.apk")
                else:
                    logger.error(f"[DurableQueue] Payload for {fingerprint} missing from artifact storage. Failing.")
                    await finish_canonical_analysis(
                        fingerprint, "FAILED", claimed_by=worker_id,
                        error="Payload missing from distributed storage.",
                    )
                    continue

            object_key, filename = file_info
            
            # Do not eagerly download the APK before attempting engine delegation:
            # _run_analysis_pipeline fetches lazily only if it falls back locally.
            # The case goes to whoever is waiting for it, not to the first analyst
            # who ever submitted the same app.
            jobs = await get_analysis_jobs_by_canonical(fingerprint)
            jobs = [j for j in jobs if j.get("status") not in SETTLED_JOB] or jobs[-1:]
            analyst_id = jobs[0].get("analyst_id") if jobs else None
            job_id = jobs[0].get("job_id") if jobs else fingerprint

            from app.routes.upload import _run_analysis_pipeline, _build_response
            # Cancelled since the claim, when there was no task to stop yet. From
            # here to `_active_tasks` nothing else gets to run.
            if not await _still_held(fingerprint, worker_id):
                logger.info(f"[DurableQueue] {fingerprint} was cancelled before it started")
                continue
            pipeline_coro = _run_analysis_pipeline(
                temp_path="",
                sha256_hash=sha256,
                analyst_id=analyst_id,
                job_id=fingerprint,  # Pass fingerprint so telemetry maps correctly
                skip_dynamic=skip_dynamic,
                object_key=object_key,
            )
            pipeline_task = asyncio.create_task(pipeline_coro, name=f"pipeline-{fingerprint[:8]}")
            claim = (fingerprint, worker_id, canonical["claimed_at"])
            _active_tasks[claim] = pipeline_task
            heartbeat = asyncio.create_task(_heartbeat_task(claim, pipeline_task))

            try:
                raw_result = await pipeline_task
                full_response = _build_response(raw_result, job_id=job_id)
                result = full_response.model_dump() if hasattr(full_response, "model_dump") else full_response.dict()

                if await finish_canonical_analysis(
                    fingerprint, "COMPLETED", claimed_by=worker_id, result=result
                ):
                    logger.info(f"[DurableQueue] Worker {worker_id} completed {fingerprint}")
                else:
                    logger.warning(f"[DurableQueue] {fingerprint} is no longer held by {worker_id}")

            except asyncio.CancelledError:
                if _stopping:
                    # The service is going down, nobody cancelled this. It was
                    # recorded as cancelled, and the worker went on to claim
                    # more work instead of ending, so shutdown never finished.
                    raise
                # Cancelled by its analyst, which the database already says, or
                # the lease was lost. Then the user did not cancel it: whoever
                # holds the run now ends it, or its lease runs out and it is
                # started again.
                logger.info(f"[DurableQueue] Worker {worker_id} stopped {fingerprint}")
            except Exception as e:
                logger.exception(f"[DurableQueue] Worker {worker_id} failed {fingerprint}: {e}")
                await finish_canonical_analysis(
                    fingerprint, "FAILED", claimed_by=worker_id, error=str(e)
                )
            finally:
                heartbeat.cancel()
                _active_tasks.pop(claim, None)
                if not any(other[0] == fingerprint for other in _active_tasks):
                    _active_telemetry.pop(fingerprint, None)
                    
        except asyncio.CancelledError:
            break
        except Exception as e:
            logger.exception(f"[DurableQueue] Worker {worker_id} crashed: {e}")
            await asyncio.sleep(5)

# ─── Startup / Shutdown ───────────────────────────────────────────────────────

_worker_tasks: list = []
_worker_ids: List[str] = []
_stopping = False

async def start_workers() -> None:
    global _worker_tasks, _worker_ids, _stopping
    _stopping = False
    # Reset any stale Processing to Queued immediately on startup for this node
    # Since we can't tell if we are the only node, actually we rely on lease expiry!
    # But wait, lease expiry works well.
    _worker_ids = [f"worker-{uuid.uuid4().hex[:6]}" for _ in range(ANALYSIS_WORKERS)]
    _worker_tasks = [
        asyncio.create_task(_worker(worker_id), name=f"analysis-worker-{i + 1}")
        for i, worker_id in enumerate(_worker_ids)
    ]
    logger.info(f"[DurableQueue] {ANALYSIS_WORKERS} durable workers started")

async def stop_workers() -> None:
    global _stopping
    _stopping = True
    for task in _worker_tasks:
        task.cancel()
    await asyncio.gather(*_worker_tasks, return_exceptions=True)
    # After the workers ended, so a run is put back at whatever step they were.
    for worker_id in _worker_ids:
        await requeue_runs_of_worker(worker_id)
    logger.info("[DurableQueue] Durable workers stopped")
