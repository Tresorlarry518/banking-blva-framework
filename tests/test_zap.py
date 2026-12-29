"""Unit tests for the OWASP ZAP integration (normalisation, no live daemon)."""
from bltf.core.finding import Severity
from bltf.integrations.zap import (
    ZapFinding,
    merge_into_result,
    normalise_alert,
    zap_risk_to_severity,
)


def test_risk_to_severity_mapping():
    assert zap_risk_to_severity("High") is Severity.HIGH
    assert zap_risk_to_severity("Medium") is Severity.MEDIUM
    assert zap_risk_to_severity("Low") is Severity.LOW
    assert zap_risk_to_severity("Informational") is Severity.INFO
    assert zap_risk_to_severity("High (Medium)") is Severity.HIGH  # leading word
    assert zap_risk_to_severity(None) is Severity.INFO
    assert zap_risk_to_severity("nonsense") is Severity.INFO


def test_normalise_alert_full():
    alert = {
        "alert": "Cross Domain Misconfiguration", "risk": "Medium", "confidence": "High",
        "url": "http://127.0.0.1:5000/", "param": "", "cweid": "264", "wascid": "14",
        "pluginId": "10098", "description": "CORS", "solution": "Restrict",
        "reference": "https://owasp.org", "evidence": "ACAO: *",
    }
    f = normalise_alert(alert)
    assert isinstance(f, ZapFinding)
    assert f.name == "Cross Domain Misconfiguration"
    assert f.severity is Severity.MEDIUM
    assert f.cwe_id == 264 and f.wasc_id == 14
    assert f.plugin_id == "10098"
    assert f.source == "OWASP ZAP"


def test_normalise_alert_negative_ids_become_none():
    f = normalise_alert({"alert": "x", "risk": "Low", "cweid": "-1", "wascid": "-1"})
    assert f.cwe_id is None and f.wasc_id is None


def test_normalise_alert_name_fallback():
    assert normalise_alert({"name": "Fallback", "risk": "Low"}).name == "Fallback"


def test_merge_into_result_adds_external_tools():
    res = {"summary": {"violated": 7}, "rules": []}
    findings = [
        normalise_alert({"alert": "A", "risk": "High"}),
        normalise_alert({"alert": "B", "risk": "High"}),
        normalise_alert({"alert": "C", "risk": "Low"}),
    ]
    merge_into_result(res, findings)
    tool = res["external_tools"][0]
    assert tool["tool"] == "OWASP ZAP"
    assert tool["total_alerts"] == 3
    assert tool["by_severity"]["HIGH"] == 2
    assert tool["by_severity"]["LOW"] == 1
    assert res["summary"]["violated"] == 7  # rule results untouched
