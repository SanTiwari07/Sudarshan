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
