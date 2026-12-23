"""Framework text and ordinary traffic must not be reported as attacker infrastructure."""

from sudarshan_core.analyzers.apk_analyzer import _scan_strings
from sudarshan_core.engines.workflow_reconstructor import NETWORK_STAGE, WorkflowReconstructor
from sudarshan_core.models.schemas import StaticAnalysisFlags


def _urls(*strings):
    flags = StaticAnalysisFlags()
    _scan_strings(strings, flags)
    return flags.hardcoded_urls_ips


def test_framework_strings_are_not_network_indicators():
    assert _urls(
        "http://schemas.android.com/apk/res/android",
        "http://*/*",
        "No-op calls. See https://crbug.com/388824130 for more info.",
    ) == []


def test_real_addresses_are_kept_and_cut_out_of_prose():
    assert _urls("send to https://evil.example.net/gate.php now", "203.0.113.9") == [
        "https://evil.example.net/gate.php", "203.0.113.9",
    ]


def test_a_framework_host_inside_another_name_is_kept():
    assert _urls("https://crbug.com.evil.example.net/x") == ["https://crbug.com.evil.example.net/x"]


def _event(hook, description, at):
    return {"id": str(at), "category": "network", "hook": hook, "timestamp_ms": at, "description": description}


def test_pages_an_app_loads_from_itself_are_not_traffic():
    workflow = WorkflowReconstructor().reconstruct([
        _event("WebView.loadUrl", "WebView loaded URL: https://localhost", 1),
        _event("URL.openConnection", "Network connection opened to: jar:file:/system/framework.jar!/x", 2),
    ])
    assert workflow.stages == []


def test_traffic_alone_is_shown_but_is_not_a_fraud_sequence():
    workflow = WorkflowReconstructor().reconstruct([
        _event("URL.openConnection", "Network connection opened to: https://api.example.net", 1),
    ])
    assert [s.label for s in workflow.stages] == [NETWORK_STAGE]
    assert workflow.fraud_sequence_detected is False
    assert workflow.sequence_label == "NETWORK_ONLY"
