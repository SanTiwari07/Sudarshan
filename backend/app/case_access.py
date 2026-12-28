"""Case visibility checks shared across API routes."""

from __future__ import annotations

import re
from typing import Any, Dict, Optional

from fastapi import HTTPException

from app.db.database import analyst_started, find_case_ref, get_case


def list_scope_analyst_id(user: dict) -> Optional[int]:
    if user.get("role") == "analyst":
        return int(user["id"])
    return None


async def assert_case_visible(user: dict, case_row: dict) -> None:
    scope = list_scope_analyst_id(user)
    if scope is None:
        return
    # A case without an owner is not in any analyst's list, so it is not theirs
    # to open or change by its hash either.
    # A lead who assigns a case hands it over, for as long as it is assigned.
    allowed = (case_row.get("analyst_id"), case_row.get("assigned_to"))
    if any(who is not None and int(who) == scope for who in allowed):
        return
    if not await analyst_started(scope, str(case_row.get("sha256") or "")):
        raise HTTPException(status_code=404, detail="Case not found.")


async def authorized_session_id(session_id: str, user: dict) -> str:
    """
    The id of a case or of a running analysis this user may see; 404 otherwise.

    A run has no case until it ends, so an unknown id is refused for an analyst
    rather than taken to be free for all.
    """
    ref = await find_case_ref(session_id)
    if ref is not None:
        await assert_case_visible(user, ref)
        return ref["sha256"]
    if re.fullmatch(r"[0-9a-fA-F]{64}", session_id):
        # Events and trackers are kept under the hash in lower case.
        session_id = session_id.lower()
    scope = list_scope_analyst_id(user)
    if scope is None or await analyst_started(scope, session_id):
        return session_id
    raise HTTPException(status_code=404, detail="Session not found.")


async def authorized_case_hash(sha256: str, user: dict) -> str:
    """The full hash of a case this user may open; 404 for any other."""
    ref = await find_case_ref(sha256)
    if ref is None:
        raise HTTPException(status_code=404, detail="Case not found. Analyze the APK first.")
    await assert_case_visible(user, ref)
    return ref["sha256"]


def assert_job_visible(user: dict, job: dict) -> None:
    """An analyst may follow or cancel only the analyses they started."""
    scope = list_scope_analyst_id(user)
    if scope is None:
        return
    owner = job.get("analyst_id")
    if owner is None or int(owner) != scope:
        raise HTTPException(status_code=404, detail="Job not found.")


async def get_authorized_case(sha256: str, user: dict) -> Dict[str, Any]:
    row = await get_case(sha256)
    if not row:
        raise HTTPException(status_code=404, detail="Case not found. Analyze the APK first.")
    await assert_case_visible(user, row)
    return row
