"""
The resilience WebSocket must enforce the same session checks as REST routes.

Regression: the handshake used to verify only the JWT signature, so a token
revoked by logout (or belonging to a disabled account) could keep streaming
live analysis events until it expired.
"""

import asyncio

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app.auth.auth import issue_session_token
from app.db.database import upsert_analysis_job
from app.db.security import revoke_session
from app.routes import resilience
from auth_helpers import ensure_user
import jwt


def _app() -> FastAPI:
    app = FastAPI()
    app.include_router(resilience.router, prefix="/api/v1")
    return app


async def _token(username: str) -> str:
    user = await ensure_user(username)
    return await issue_session_token(user)


async def _start_analysis(username: str, session_id: str) -> None:
    user = await ensure_user(username)
    await upsert_analysis_job({
        "job_id": f"job-{username}-{session_id}", "status": "processing", "sha256": session_id,
        "analyst_id": user["id"], "queued_at": "2026-01-01T00:00:00+00:00",
    })


def test_ws_accepts_live_session():
    token = asyncio.run(_token("ws_live_user"))
    asyncio.run(_start_analysis("ws_live_user", "s1"))
    with TestClient(_app()) as client:
        with client.websocket_connect(f"/api/v1/analysis/s1/events/ws?token={token}"):
            pass  # accepted


def test_ws_does_not_stream_an_analysis_someone_else_started():
    token = asyncio.run(_token("ws_other_user"))
    asyncio.run(_start_analysis("ws_live_user", "s1"))
    with TestClient(_app()) as client:
        with pytest.raises(WebSocketDisconnect) as exc:
            with client.websocket_connect(f"/api/v1/analysis/s1/events/ws?token={token}") as ws:
                ws.receive_json()
        assert exc.value.code == 4404


def test_ws_rejects_revoked_session():
    token = asyncio.run(_token("ws_revoked_user"))
    jti = jwt.decode(token, options={"verify_signature": False})["jti"]
    asyncio.run(revoke_session(jti, revoked_by=None, reason="test"))
    with TestClient(_app()) as client:
        with pytest.raises(WebSocketDisconnect) as exc:
            with client.websocket_connect(f"/api/v1/analysis/s1/events/ws?token={token}") as ws:
                ws.receive_json()
        assert exc.value.code == 4401


def test_ws_rejects_missing_token():
    with TestClient(_app()) as client:
        with pytest.raises(WebSocketDisconnect) as exc:
            with client.websocket_connect("/api/v1/analysis/s1/events/ws") as ws:
                ws.receive_json()
        assert exc.value.code == 4401
