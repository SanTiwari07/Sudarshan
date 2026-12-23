"""Gateway must run static analysis locally when the engine is down, while NEVER executing samples dynamically unless SUDARSHAN_ALLOW_GATEWAY_DYNAMIC is set."""

import os
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

os.environ.setdefault(
    "JWT_SECRET_KEY",
    "test-only-jwt-secret-for-gateway-blocker-tests-not-for-production",
)

from app.routes.upload import _run_analysis_pipeline
from sudarshan_core.models.schemas import AndroguardOutput, StaticAnalysisFlags


def _fake_androguard_output():
    return AndroguardOutput(
        package_name="com.example.benign",
        app_label="BenignApp",
        permissions=["android.permission.INTERNET"],
        flags=StaticAnalysisFlags(),
        suspicious_strings=[],
    )


async def _run_local_mocked(monkeypatch, *, skip_dynamic: bool, multistage: bool = False):
    monkeypatch.delenv("SUDARSHAN_ALLOW_GATEWAY_DYNAMIC", raising=False)
    monkeypatch.setenv("SUDARSHAN_MULTISTAGE", "true" if multistage else "false")
    monkeypatch.setenv("SUDARSHAN_ENABLE_MOBSF", "false")

    async def _no_engine(*_a, **_k):
        return None

    async def _no_correlate(*_a, **_k):
        return {"available": False}

    async def _no_llm(*_a, **_k):
        return {"plain_english_narrative": "ok"}

    async def _noop_async(*_a, **_k):
        return None

    frida_spy = AsyncMock(return_value={"available": True, "bfci": 99.0})
    multistage_spy = MagicMock()
    apktool_stub = MagicMock(is_available=MagicMock(return_value=False))
    jadx_stub = MagicMock(is_available=MagicMock(return_value=False))

    with (
        patch("app.routes.upload._call_analysis_engine", side_effect=_no_engine),
        patch("app.routes.upload.analyze_apk", return_value=_fake_androguard_output()),
        patch("app.routes.upload._get_apktool_engine", return_value=apktool_stub),
        patch("app.routes.upload._get_jadx_engine", return_value=jadx_stub),
        patch("app.routes.upload.get_sandbox_status", return_value={"ready": True, "message": "ready"}),
        patch("sudarshan_core.engines.frida_sandbox.run_frida_analysis", frida_spy),
        patch("sudarshan_core.engines.multi_stage_engine.MultiStageEngine", multistage_spy),
        patch("app.routes.upload.correlate", side_effect=_no_correlate),
        patch("app.routes.upload.analyze_with_llm", side_effect=_no_llm),
        patch("app.routes.upload.save_case", side_effect=_noop_async),
        patch("app.routes.upload.record_run", side_effect=_noop_async),
        patch("app.routes.upload.build_investigation_index", return_value=None),
    ):
        res = await _run_analysis_pipeline(
            "/tmp/benign.apk", "a" * 64, analyst_id=1, skip_dynamic=skip_dynamic
        )
    return res, frida_spy, multistage_spy


@pytest.mark.anyio
async def test_gateway_runs_static_locally_and_blocks_dynamic_when_engine_down(monkeypatch):
    res, frida_spy, multistage_spy = await _run_local_mocked(
        monkeypatch, skip_dynamic=False, multistage=False
    )
    assert res["package_name"] == "com.example.benign"
    assert res["app_name"] == "BenignApp"
    dyn = res["dynamic_result"]
    assert dyn["available"] is False
    assert dyn["runtime_attempted"] is False
    assert dyn["dynamic_status"] == "GATEWAY_DYNAMIC_DISABLED"
    assert "SUDARSHAN_ALLOW_GATEWAY_DYNAMIC" in dyn["error"]
    assert frida_spy.call_count == 0
    assert multistage_spy.call_count == 0


@pytest.mark.anyio
async def test_gateway_blocks_multistage_engine_when_flag_unset(monkeypatch):
    res, frida_spy, multistage_spy = await _run_local_mocked(
        monkeypatch, skip_dynamic=False, multistage=True
    )
    assert res["dynamic_result"]["dynamic_status"] == "GATEWAY_DYNAMIC_DISABLED"
    assert frida_spy.call_count == 0
    assert multistage_spy.call_count == 0


@pytest.mark.anyio
async def test_gateway_skip_dynamic_succeeds_when_engine_down(monkeypatch):
    res, frida_spy, multistage_spy = await _run_local_mocked(
        monkeypatch, skip_dynamic=True, multistage=False
    )
    assert res["package_name"] == "com.example.benign"
    dyn = res["dynamic_result"]
    assert dyn["available"] is False
    assert dyn["runtime_attempted"] is False
    assert dyn["dynamic_status"] == "SKIPPED_BY_USER"
    assert frida_spy.call_count == 0
    assert multistage_spy.call_count == 0
