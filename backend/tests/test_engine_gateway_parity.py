"""Regression tests for engine/gateway scoring parity, app_name, async SHA-256, idle imports, MobSF opt-in, and auth hardening."""

from __future__ import annotations

import hashlib
import importlib.util
import os
import shutil
import subprocess
import sys
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

os.environ.setdefault("JWT_SECRET_KEY", "test_secret_key_for_pytest_minimum_length_32")
os.environ.setdefault("SUDARSHAN_RATE_LIMIT_DISABLED", "true")

BACKEND = Path(__file__).resolve().parents[1]
ROOT = BACKEND.parent
ENGINE_MAIN_PATH = ROOT / "analysis-engine" / "app" / "main.py"
APK = ROOT / "tests" / "apks" / "BASE-07-BOI.apk"


def _load_engine_main(name: str = "engine_main_parity_test"):
    spec = importlib.util.spec_from_file_location(name, str(ENGINE_MAIN_PATH))
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.skipif(not APK.is_file(), reason="baseline APK not present")
@pytest.mark.anyio
async def test_engine_and_gateway_agree_on_benign_apk_and_app_name(monkeypatch, tmp_path):
    """Bug 2 & Bug 4: engine and gateway local path produce identical final_risk_score and real app_name."""
    apk_copy = tmp_path / "BASE-07-BOI.apk"
    shutil.copy2(APK, apk_copy)
    sha = hashlib.sha256(apk_copy.read_bytes()).hexdigest()

    monkeypatch.setenv("SUDARSHAN_DB_PATH", str(tmp_path / "parity.db"))
    monkeypatch.setenv("UPLOADS_DIR", str(tmp_path / "uploads"))
    monkeypatch.setenv("SUDARSHAN_ENABLE_MOBSF", "false")
    monkeypatch.setenv("MOBSF_HOST", "")
    for k in ("VIRUSTOTAL_API_KEY", "OTX_API_KEY", "ABUSEIPDB_API_KEY",
              "GEMINI_API_KEY", "GEMINI_PRIMARY_API_KEY", "GEMINI_FALLBACK_API_KEY", "GOOGLE_API_KEY"):
        monkeypatch.setenv(k, "")

    engine_main = _load_engine_main("engine_main_parity_real")
    monkeypatch.setattr(engine_main, "UPLOADS_DIR", tmp_path / "uploads")

    from app.db.database import init_db
    from app.routes import upload

    await init_db()

    async def _no_engine(*_a, **_k):
        return None

    monkeypatch.setattr(upload, "_call_analysis_engine", _no_engine)

    eng_res = await engine_main._execute_analysis_pipeline(str(apk_copy), sha, skip_dynamic=True)
    gw_res = await upload._run_analysis_pipeline(str(apk_copy), sha, analyst_id=None, skip_dynamic=True)

    assert eng_res["final_risk_score"] == gw_res["final_risk_score"]
    assert eng_res["base_score"] == gw_res["base_score"]
    assert eng_res["risk_band"] == gw_res["risk_band"]
    assert eng_res["family_classification"] == gw_res["family_classification"]
    # Bug 4: engine must expose app_label ("BOIMobile"), not package_name
    assert eng_res["app_name"] == "BOIMobile"
    assert gw_res["app_name"] == "BOIMobile"
    assert eng_res["analysis_completeness"]["static_mobsf"] is False
    assert eng_res["analysis_completeness"]["static_mobsf_enabled"] is False
    assert gw_res["analysis_completeness"]["static_mobsf"] is False
    assert gw_res["analysis_completeness"]["static_mobsf_enabled"] is False


@pytest.mark.skipif(not APK.is_file(), reason="baseline APK not present")
@pytest.mark.anyio
@pytest.mark.parametrize("mobsf", [False, True])
async def test_a_debug_signed_bank_package_is_caught(monkeypatch, tmp_path, mobsf):
    """MobSF, on or off, must not decide whether the signer check can run."""
    from sudarshan_core.analyzers import apk_analyzer
    from sudarshan_core.services.mobsf_client import MobSFClient

    apk = tmp_path / "clone.apk"
    shutil.copy2(APK, apk)
    sha = hashlib.sha256(apk.read_bytes()).hexdigest()
    monkeypatch.setenv("SUDARSHAN_DB_PATH", str(tmp_path / "signer.db"))
    monkeypatch.setenv("UPLOADS_DIR", str(tmp_path / "uploads"))
    monkeypatch.setenv("SUDARSHAN_ENABLE_MOBSF", str(mobsf).lower())
    monkeypatch.setenv("MOBSF_HOST", "http://mobsf.invalid")
    prose = {"certificate_info": "Binary is signed", "certificate_findings": []}
    report = MobSFClient()._parse_report(
        {"package_name": "com.boi.mobile", "certificate_analysis": prose}, {}, "0" * 32
    )
    monkeypatch.setattr(MobSFClient, "is_available", AsyncMock(return_value=True))
    monkeypatch.setattr(MobSFClient, "analyze", AsyncMock(return_value=report))

    real = apk_analyzer.analyze_apk(str(apk))
    if real.engine != "rust":
        pytest.skip("rust-engine is not built")
    claimed = real.model_copy(update={"package_name": "com.boi.mobile"})

    engine_main = _load_engine_main("engine_main_signer")
    monkeypatch.setattr(engine_main, "UPLOADS_DIR", tmp_path / "uploads")
    from app.db.database import init_db
    from app.routes import upload

    await init_db()
    monkeypatch.setattr(apk_analyzer, "analyze_apk", lambda _p: claimed)
    monkeypatch.setattr(upload, "analyze_apk", lambda _p: claimed)
    monkeypatch.setattr(upload, "_call_analysis_engine", AsyncMock(return_value=None))

    results = [
        await engine_main._execute_analysis_pipeline(str(apk), sha, skip_dynamic=True),
        await upload._run_analysis_pipeline(str(apk), sha, analyst_id=None, skip_dynamic=True),
    ]
    for result in results:
        signer = result["vide"]["signer_impersonation"]
        assert signer["detected"] and signer["debug_signed"]
        assert signer["signer_sha256"] == real.certificate["sha256"]
        assert result["certificate"] == {**(prose if mobsf else {}), **real.certificate}
        assert result["risk_band"] == "Critical"


BROKEN_MOBSF = {
    "package_name": "Unknown",
    "permissions": {"android.permission.INTERNET": {"status": None}},
    "certificate_analysis": "Error parsing certificate",
    "activities": None, "services": "error", "receivers": [{"name": "a.B"}, 7],
    "providers": None, "emails": None, "urls": None, "domains": None,
    "code_analysis": {"findings": [{"severity": "high"}, {"severity": "high", "title": "t", "description": "d"}]},
    "binary_analysis": [{"name": "lib.so", "symbols": None}],
}
WRONG_TYPES = {
    "package_name": ["x"], "app_name": {"error": "failed"}, "version_name": 123, "size": ["10 MB"],
    "permissions": {"android.permission.INTERNET": "normal"},
    "activities": [{"name": {"nested": 1}, "exported": True}],
    "services": [{"name": 5, "exported": "true"}], "receivers": [{"name": "a.B", "exported": True}],
    "browsable_activities": {"browsable": 123, "activities": "com.a.B"},
    "urls": [{"url": 12345}, {"url": ["x"]}, 7], "secrets": [{"secret": 1}],
    "manifest_analysis": {"manifest_findings": [
        {"severity": 123, "title": ["bad"], "description": {"x": 1}},
        {"severity": "high", "title": "m", "description": "d"},
    ]},
    "code_analysis": {"high": {"r": {"metadata": "str", "files": 99}, "t": {}}},
    "binary_analysis": [{"name": "lib.so", "symbols": 123}],
}


@pytest.mark.anyio
@pytest.mark.parametrize("raw", [BROKEN_MOBSF, WRONG_TYPES])
async def test_a_broken_mobsf_report_cannot_weaken_the_analysis(monkeypatch, tmp_path, raw):
    """MobSF adds evidence. A partial or malformed report must not remove any."""
    from sudarshan_core.models.schemas import AndroguardOutput, StaticAnalysisFlags
    from sudarshan_core.services.mobsf_client import MobSFClient

    monkeypatch.setenv("SUDARSHAN_DB_PATH", str(tmp_path / "mobsf.db"))
    monkeypatch.setenv("UPLOADS_DIR", str(tmp_path / "uploads"))
    monkeypatch.setenv("SUDARSHAN_ENABLE_MOBSF", "true")
    monkeypatch.setenv("MOBSF_HOST", "http://mobsf.invalid")
    for k in ("VIRUSTOTAL_API_KEY", "OTX_API_KEY", "ABUSEIPDB_API_KEY",
              "GEMINI_API_KEY", "GEMINI_PRIMARY_API_KEY", "GEMINI_FALLBACK_API_KEY", "GOOGLE_API_KEY"):
        monkeypatch.setenv(k, "")
    report = MobSFClient()._parse_report(raw, "no scorecard", "0" * 32)
    monkeypatch.setattr(MobSFClient, "is_available", AsyncMock(return_value=True))
    monkeypatch.setattr(MobSFClient, "analyze", AsyncMock(return_value=report))

    apk = tmp_path / "dummy.apk"
    apk.write_bytes(b"PK\x03\x04dummy")
    sha = hashlib.sha256(apk.read_bytes()).hexdigest()
    sms = ["android.permission.READ_SMS", "android.permission.SEND_SMS"]
    ours = AndroguardOutput(
        package_name="com.example.loader", app_label="Loader", permissions=sms,
        flags=StaticAnalysisFlags(
            has_sms_read_write=True, has_concealed_payload=True,
            concealment_evidence=["assets/a.bin: hidden DEX"], limited_static_visibility=True,
        ),
        suspicious_strings=[], certificate={"sha256": "ab" * 32},
    )

    engine_main = _load_engine_main("engine_main_broken_mobsf")
    monkeypatch.setattr(engine_main, "UPLOADS_DIR", tmp_path / "uploads")
    from app.db.database import init_db
    from app.routes import upload

    await init_db()
    from sudarshan_core.analyzers import apk_analyzer
    monkeypatch.setattr(apk_analyzer, "analyze_apk", lambda _p: ours)
    monkeypatch.setattr(upload, "analyze_apk", lambda _p: ours)

    engine = await engine_main._execute_analysis_pipeline(str(apk), sha, skip_dynamic=True)
    monkeypatch.setattr(upload, "_call_analysis_engine", AsyncMock(return_value=dict(engine)))
    delegated = await upload._run_analysis_pipeline(str(apk), sha, analyst_id=None, skip_dynamic=True)
    monkeypatch.setattr(upload, "_call_analysis_engine", AsyncMock(return_value=None))
    local = await upload._run_analysis_pipeline(str(apk), sha, analyst_id=None, skip_dynamic=True)

    for result in (delegated, local):
        assert result["package_name"] == "com.example.loader"
        assert result["all_permissions"] == [*sms, "android.permission.INTERNET"]
        assert [p["permission"] for p in result["dangerous_perms"]] == sms
        assert result["certificate"] == {"sha256": "ab" * 32}
        assert result["receivers"] == ["a.B"]
        assert result["concealment_evidence"] and result["limited_static_visibility"]
        assert result["app_name"] == "Loader"
        for kind in ("code_findings", "manifest_findings"):
            assert [f.title for f in result[kind]] == [f["title"] for f in engine[kind]]
        assert "t" in [f.title for f in result["code_findings"]]
        assert result["final_risk_score"] == engine["final_risk_score"]
        upload._build_response(result)


@pytest.mark.anyio
async def test_engine_and_gateway_agree_when_jadx_sets_fraud_flags(monkeypatch, tmp_path):
    """Bug 2 regression: JADX fraud_class_hits must update scoring flags in BOTH engine and gateway."""
    from sudarshan_core.engines.apktool_engine import ApktoolResult
    from sudarshan_core.engines.jadx_engine import JadxResult
    from sudarshan_core.models.schemas import AndroguardOutput, StaticAnalysisFlags

    monkeypatch.setenv("SUDARSHAN_DB_PATH", str(tmp_path / "jadx_parity.db"))
    monkeypatch.setenv("UPLOADS_DIR", str(tmp_path / "uploads"))
    monkeypatch.setenv("SUDARSHAN_ENABLE_MOBSF", "false")
    monkeypatch.setenv("MOBSF_HOST", "http://127.0.0.1:9999")  # Set host, but opt-in is false -> must NOT run

    fake_apk = tmp_path / "dummy.apk"
    fake_apk.write_bytes(b"PK\x03\x04dummy")
    sha = hashlib.sha256(fake_apk.read_bytes()).hexdigest()

    fake_ag = AndroguardOutput(
        package_name="com.example.jadxtest",
        app_label="JadxTestApp",
        permissions=["android.permission.INTERNET"],
        flags=StaticAnalysisFlags(targets_indian_banks=True, indian_bank_packages_found=["com.boi"]),
        suspicious_strings=[],
    )
    fake_jadx_res = JadxResult(
        available=True,
        fraud_class_hits=["SMS_RECEIVER:com.example.SmsStealer", "ACCESSIBILITY_SERVICE:com.example.AccSvc"],
        decompiled_class_count=12,
    )
    fake_apktool_res = ApktoolResult(available=False)

    jadx_stub = MagicMock()
    jadx_stub.is_available.return_value = True
    jadx_stub.analyze.return_value = fake_jadx_res
    apktool_stub = MagicMock()
    apktool_stub.is_available.return_value = False
    apktool_stub.analyze.return_value = fake_apktool_res

    mobsf_spy = AsyncMock(side_effect=AssertionError("MobSF must not run when SUDARSHAN_ENABLE_MOBSF is false"))

    engine_main = _load_engine_main("engine_main_jadx_parity")
    monkeypatch.setattr(engine_main, "UPLOADS_DIR", tmp_path / "uploads")
    monkeypatch.setattr(engine_main, "_get_jadx", lambda: jadx_stub)
    monkeypatch.setattr(engine_main, "_get_apktool", lambda: apktool_stub)

    from app.db.database import init_db
    from app.routes import upload

    await init_db()

    async def _no_engine(*_a, **_k):
        return None

    async def _no_correlate(*_a, **_k):
        return {"available": False}

    async def _no_llm(*_a, **_k):
        return {"plain_english_narrative": "ok"}

    async def _noop_async(*_a, **_k):
        return None

    with (
        patch("sudarshan_core.analyzers.apk_analyzer.analyze_apk", return_value=fake_ag),
        patch("app.routes.upload.analyze_apk", return_value=fake_ag),
        patch("sudarshan_core.services.threat_correlator.correlate", side_effect=_no_correlate),
        patch("app.routes.upload.correlate", side_effect=_no_correlate),
        patch("sudarshan_core.services.mobsf_client.MobSFClient.analyze", mobsf_spy),
        patch("sudarshan_core.services.mobsf_client.MobSFClient.is_available", mobsf_spy),
        patch("app.routes.upload._call_analysis_engine", side_effect=_no_engine),
        patch("app.routes.upload._get_jadx_engine", return_value=jadx_stub),
        patch("app.routes.upload._get_apktool_engine", return_value=apktool_stub),
        patch("app.routes.upload.analyze_with_llm", side_effect=_no_llm),
        patch("app.routes.upload.save_case", side_effect=_noop_async),
        patch("app.routes.upload.record_run", side_effect=_noop_async),
        patch("app.routes.upload.build_investigation_index", return_value=None),
    ):
        eng_res = await engine_main._execute_analysis_pipeline(str(fake_apk), sha, skip_dynamic=True)
        gw_res = await upload._run_analysis_pipeline(str(fake_apk), sha, analyst_id=None, skip_dynamic=True)

    assert eng_res["has_sms_read_write"] is True
    assert eng_res["has_accessibility_abuse"] is True
    assert eng_res["final_risk_score"] == gw_res["final_risk_score"]
    assert eng_res["base_score"] == gw_res["base_score"]
    assert eng_res["risk_band"] == gw_res["risk_band"]
    assert eng_res["family_classification"] == gw_res["family_classification"]
    assert eng_res["app_name"] == "JadxTestApp"
    assert gw_res["app_name"] == "JadxTestApp"
    assert mobsf_spy.call_count == 0


@pytest.mark.anyio
async def test_resource_limited_apk_is_incomplete_and_never_rated_safe(monkeypatch, tmp_path):
    """A bomb refused by sudarshan-static must not hit Androguard/Java or score Safe."""
    from sudarshan_core.analyzers import apk_analyzer, native_static
    from sudarshan_core.engines.apktool_engine import ApktoolEngine

    monkeypatch.setenv("SUDARSHAN_DB_PATH", str(tmp_path / "limit.db"))
    monkeypatch.setenv("UPLOADS_DIR", str(tmp_path / "uploads"))
    monkeypatch.setenv("SUDARSHAN_ENABLE_MOBSF", "false")
    monkeypatch.setenv("MOBSF_HOST", "")
    monkeypatch.setenv("SUDARSHAN_ENABLE_JADX", "false")
    for k in ("VIRUSTOTAL_API_KEY", "OTX_API_KEY", "ABUSEIPDB_API_KEY",
              "GEMINI_API_KEY", "GEMINI_PRIMARY_API_KEY", "GEMINI_FALLBACK_API_KEY", "GOOGLE_API_KEY"):
        monkeypatch.setenv(k, "")

    apk = tmp_path / "bomb.apk"
    apk.write_bytes(b"PK\x03\x04bomb")
    sha = hashlib.sha256(apk.read_bytes()).hexdigest()

    monkeypatch.setattr(native_static, "find_binary", lambda: "sudarshan-static")
    monkeypatch.setattr(
        native_static, "scan",
        MagicMock(side_effect=native_static.LimitError("scan exited 1 archive expansion limit")),
    )
    monkeypatch.setattr(
        native_static, "decode",
        MagicMock(side_effect=native_static.LimitError("decode exited 1 decode limit")),
    )
    monkeypatch.setattr(
        apk_analyzer, "_androguard_analysis",
        MagicMock(side_effect=AssertionError("Androguard must not run on a refused APK")),
    )
    monkeypatch.setattr(
        ApktoolEngine, "_run_and_analyze",
        MagicMock(side_effect=AssertionError("Java APKTool must not run on a refused APK")),
    )

    engine_main = _load_engine_main("engine_main_limit_test")
    monkeypatch.setattr(engine_main, "UPLOADS_DIR", tmp_path / "uploads")
    monkeypatch.setattr(engine_main, "_apktool", ApktoolEngine())

    from app.db.database import init_db
    from app.routes import upload

    await init_db()
    monkeypatch.setattr(upload, "_apktool_engine", ApktoolEngine())

    engine = await engine_main._execute_analysis_pipeline(str(apk), sha, skip_dynamic=True)
    monkeypatch.setattr(upload, "_call_analysis_engine", AsyncMock(return_value=dict(engine)))
    delegated = await upload._run_analysis_pipeline(str(apk), sha, analyst_id=None, skip_dynamic=True)
    monkeypatch.setattr(upload, "_call_analysis_engine", AsyncMock(return_value=None))
    local = await upload._run_analysis_pipeline(str(apk), sha, analyst_id=None, skip_dynamic=True)

    for res in (engine, delegated, local):
        assert res["risk_band"] != "Safe"
        assert res["risk_band"] == "Suspicious"
        assert res["frs_breakdown"]["verdict_floored_for_visibility"] is True
        assert res["confidence"] <= 45.0
        assert res["limited_static_visibility"] is True
        assert res["analysis_completeness"]["static_androguard"] is False
        assert "archive expansion limit" in res["analysis_completeness"]["static_error"]
        assert res["apktool_enrichment"]["available"] is False
        assert "decode limit" in res["apktool_enrichment"]["error"]
        assert any("archive expansion limit" in line for line in res["concealment_evidence"])
        assert any(
            "archive expansion limit" in line
            for line in res["risk_explanation"]["evidence_lines"]
        )

    for res in (delegated, local):
        resp = upload._build_response(res)
        assert resp.risk_band == "Suspicious"
        assert resp.frs_breakdown.verdict_floored_for_visibility is True
        assert resp.apktool_enrichment["error"] and "decode limit" in resp.apktool_enrichment["error"]


@pytest.mark.anyio
async def test_engine_async_endpoint_computes_sha256_when_omitted(monkeypatch, tmp_path):
    """Bug 3: /api/v1/analyze/async must compute SHA-256 instead of using 'unknown'."""
    from httpx import ASGITransport, AsyncClient

    engine_main = _load_engine_main("engine_main_async_sha")
    monkeypatch.setattr(engine_main, "UPLOADS_DIR", tmp_path / "uploads")
    monkeypatch.setenv("UPLOADS_DIR", str(tmp_path / "uploads"))
    monkeypatch.delenv("ANALYSIS_ENGINE_INTERNAL_TOKEN", raising=False)

    payload_bytes = b"PK\x03\x04unique-payload-for-async-sha256-test"
    expected_sha = hashlib.sha256(payload_bytes).hexdigest()

    from sudarshan_core.storage.artifact_storage import get_storage
    src_file = tmp_path / "sample.apk"
    src_file.write_bytes(payload_bytes)
    storage = get_storage()
    await storage.put_file(str(src_file), "apks/no_hash_sample.apk")

    seen_hashes = []

    async def _fake_pipeline(apk_path, sha256_hash, timeout_seconds=60, skip_dynamic=False):
        seen_hashes.append(sha256_hash)
        return {"sha256": sha256_hash, "final_risk_score": 0.0, "risk_band": "Safe"}

    monkeypatch.setattr(engine_main, "_execute_analysis_pipeline", _fake_pipeline)

    async with AsyncClient(transport=ASGITransport(app=engine_main.app), base_url="http://engine") as c:
        resp = await c.post(
            "/api/v1/analyze/async",
            json={"object_key": "apks/no_hash_sample.apk", "skip_dynamic": True},
        )
        assert resp.status_code == 200
        job_id = resp.json()["job_id"]
        status_resp = await c.get(f"/api/v1/status/{job_id}")
        assert status_resp.status_code == 200
        assert status_resp.json()["status"] == "COMPLETED"

    assert seen_hashes == [expected_sha]
    assert seen_hashes[0] != "unknown"


def test_engine_idle_import_does_not_load_androguard():
    """Bug 3: importing analysis-engine/app/main.py while idle must not import androguard."""
    env = os.environ.copy()
    env["PYTHONPATH"] = os.pathsep.join([str(ROOT / "analysis-engine"), str(ROOT / "shared")])
    code = (
        "import sys; import app.main; "
        "loaded = [m for m in sys.modules if m == 'androguard' or m.startswith('androguard.')]; "
        "assert not loaded, f'androguard loaded at import: {loaded[:5]}'"
    )
    res = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True)
    assert res.returncode == 0, res.stderr


def test_auth_has_no_hardcoded_backdoor_password():
    """Requirement 5: verify_password must not accept a hardcoded backdoor password."""
    from app.auth.auth import hash_password, verify_password

    real_hash = hash_password("ActualStrongPassword!99")
    assert verify_password("ActualStrongPassword!99", real_hash) is True
    assert verify_password("Admin123!", real_hash) is False


def test_gemini_fallback_template_is_honest_for_safe_band():
    """Requirement 5: fallback template must not brand Safe APKs as suspicious."""
    from app.ai.gemini_client import _get_fallback_template

    tpl = _get_fallback_template(
        [],
        "Gemini API key not configured",
        risk_result={"final_risk_score": 12.5, "risk_band": "Safe"},
        package_name="org.fossify.math",
    )
    assert "suspicious behavioral indicators" not in tpl["plain_english_narrative"].lower()
    assert "Safe" in tpl["plain_english_narrative"]
    assert tpl["confidence"] == "Low"
