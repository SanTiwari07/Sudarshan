"""MobSF client helpers - report readiness and timeout policy."""

from sudarshan_core.services.mobsf_client import MobSFClient


def test_report_ready_requires_identity_or_permissions():
    assert MobSFClient._report_ready({}) is False
    assert MobSFClient._report_ready({"package_name": "com.example.app"}) is True
    assert MobSFClient._report_ready({"permissions": {"android.permission.INTERNET": {}}}) is True


def test_parse_report_ignores_boolean_identity_fields():
    raw = {
        "package_name": True,
        "app_name": False,
        "version_name": True,
        "size": False,
        "version_code": 42,
        "min_sdk": "24",
    }
    report = MobSFClient()._parse_report(raw, {}, "0" * 32)
    assert report["package_name"] == ""
    assert report["app_name"] == ""
    assert report["version_name"] == ""
    assert report["size"] == ""
    assert report["version_code"] == "42"
    assert report["min_sdk"] == "24"


def test_parse_report_keeps_findings_when_optional_fields_have_wrong_types():
    raw = {
        "code_analysis": {
            "findings": {
                "android_webview": {
                    "metadata": {
                        "severity": "high",
                        "description": "Calls addJavascriptInterface against com.sbi.lotusintouch",
                        "cwe": ["CWE-295"],
                        "masvs": 42,
                        "owasp-mobile": {"code": "M3"},
                    },
                    "files": {"com/evil/Bridge.java": "10,12"},
                },
                "unusable_required": {
                    "metadata": {
                        "severity": 123,
                        "description": "bad severity",
                        "cwe": ["CWE-1"],
                    },
                    "files": {},
                },
            }
        },
        "manifest_analysis": [
            {
                "severity": "high",
                "title": "Exported service",
                "description": "Service is exported",
                "component": ["com.evil.Svc"],
            },
            {
                "severity": "high",
                "title": ["bad title"],
                "description": "dropped",
            },
        ],
    }
    client = MobSFClient()
    report = client._parse_report(raw, {}, "0" * 32)
    code_findings = report["code_analysis"]["findings"]
    assert len(code_findings) == 1
    finding = code_findings[0]
    assert finding["rule_id"] == "android_webview"
    assert finding["severity"] == "high"
    assert finding["cwe"] == ""
    assert finding["masvs"] == ""
    assert finding["owasp"] == ""
    assert finding["files"] == ["com/evil/Bridge.java"]

    flags = client.extract_flags(report)
    assert flags["targets_indian_banks"] is True
    assert "com.sbi" in flags["indian_bank_packages_found"]
    assert "addJavascriptInterface" in flags["dangerous_apis_found"]

    manifest_findings = report["manifest_analysis"]
    assert len(manifest_findings) == 1
    assert manifest_findings[0]["title"] == "Exported service"
    assert manifest_findings[0]["component"] == ""


def test_findings_defaults_invalid_optional_list_field():
    from sudarshan_core.models.schemas import CodeFinding
    from sudarshan_core.services.mobsf_client import _findings

    items = [
        {
            "severity": "warning",
            "title": "Bad files list",
            "description": "Uses Runtime.exec",
            "files": ["ok.java", 99],
        },
        "not-a-dict",
    ]
    parsed = _findings(items, CodeFinding)
    assert len(parsed) == 1
    assert parsed[0]["title"] == "Bad files list"
    assert parsed[0]["files"] == []


def test_parse_report_ignores_non_string_component_names_while_keeping_valid_records():
    raw = {
        "activities": [
            {"name": {"name": "X"}, "exported": True},
            {"name": False, "email": "fake@example.com", "exported": True},
            {"name": "com.ok.Act", "exported": True},
        ],
        "services": [
            {"name": {"name": "Y"}, "exported": "true"},
            {"name": "com.ok.Svc", "exported": "true"},
        ],
        "receivers": [
            {"name": {"email": "Z"}, "exported": True},
            {"name": "com.ok.Rcv", "exported": True},
        ],
        "providers": [
            {"name": {"name": "P"}},
            {"name": "com.ok.Prov"},
        ],
        "emails": [
            {"email": "sec@example.com"},
            {"name": "alt@example.com"},
            "direct@example.com",
            {"email": {"email": "nested@example.com"}},
        ],
    }
    report = MobSFClient()._parse_report(raw, {}, "0" * 32)
    assert report["activities"] == ["com.ok.Act"]
    assert report["exported_activities"] == ["com.ok.Act"]
    assert report["services"] == ["com.ok.Svc"]
    assert report["exported_services"] == ["com.ok.Svc"]
    assert report["receivers"] == ["com.ok.Rcv"]
    assert report["exported_receivers"] == ["com.ok.Rcv"]
    assert report["providers"] == ["com.ok.Prov"]
    assert report["emails"] == ["sec@example.com", "alt@example.com", "direct@example.com"]
