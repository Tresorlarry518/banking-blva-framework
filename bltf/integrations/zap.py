"""OWASP ZAP integration (Layer 4).

This module drives a running OWASP ZAP daemon through its REST API and turns
ZAP's alerts into findings shaped like the Business Rules Engine's own output.
It uses only ``requests`` so the framework gains no heavy dependency; the ZAP
daemon itself is an external process the operator starts (for example
``zap.sh -daemon -host 127.0.0.1 -port 8080 -config api.key=<KEY>``).

Why integrate ZAP at all? ZAP is strong at the *technical* and configuration
flaws the Business Rules Engine deliberately does not cover (missing security
headers, injection reflections, cookie flags, information leaks). Running the
two together gives one assessment that spans both signature-based and
business-logic findings — the complementary coverage argued for in Chapter 2.

Safety: the scan target is validated with the same loopback/RFC-1918 guard the
rest of the framework uses, so ZAP cannot be aimed at an external host unless
the operator explicitly opts in with ``allow_external=True``.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import requests

from ..config import UnsafeTargetError, _host_is_local_or_private
from ..core.finding import Severity


class ZapError(RuntimeError):
    """Raised when ZAP cannot be reached or a ZAP action fails."""


# ZAP reports risk as a word; map it onto the framework's Severity scale.
_RISK_TO_SEVERITY = {
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "informational": Severity.INFO,
    "info": Severity.INFO,
}


def zap_risk_to_severity(risk: Optional[str]) -> Severity:
    """Map a ZAP ``risk`` string (High/Medium/Low/Informational) to Severity."""
    if not risk:
        return Severity.INFO
    # ZAP sometimes returns e.g. "High (Medium)" — take the leading word.
    key = str(risk).split("(")[0].strip().lower()
    return _RISK_TO_SEVERITY.get(key, Severity.INFO)


@dataclass
class ZapFinding:
    """One ZAP alert, normalised to the framework's reporting shape."""

    source: str = "OWASP ZAP"
    name: str = ""
    severity: Severity = Severity.INFO
    confidence: str = ""
    url: str = ""
    param: str = ""
    cwe_id: Optional[int] = None
    wasc_id: Optional[int] = None
    plugin_id: Optional[str] = None
    description: str = ""
    solution: str = ""
    reference: str = ""
    evidence: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source": self.source,
            "name": self.name,
            "severity": self.severity.name,
            "confidence": self.confidence,
            "url": self.url,
            "param": self.param,
            "cwe_id": self.cwe_id,
            "wasc_id": self.wasc_id,
            "plugin_id": self.plugin_id,
            "description": self.description,
            "solution": self.solution,
            "reference": self.reference,
            "evidence": self.evidence,
        }


def _int_or_none(value: Any) -> Optional[int]:
    try:
        n = int(value)
    except (TypeError, ValueError):
        return None
    # ZAP uses -1 for "not applicable".
    return n if n >= 0 else None


def normalise_alert(alert: Dict[str, Any]) -> ZapFinding:
    """Convert one raw ZAP alert dict into a :class:`ZapFinding`.

    Pure function (no network), so it is unit-testable without a live ZAP.
    """
    return ZapFinding(
        name=str(alert.get("alert") or alert.get("name") or "").strip(),
        severity=zap_risk_to_severity(alert.get("risk")),
        confidence=str(alert.get("confidence") or "").strip(),
        url=str(alert.get("url") or "").strip(),
        param=str(alert.get("param") or "").strip(),
        cwe_id=_int_or_none(alert.get("cweid")),
        wasc_id=_int_or_none(alert.get("wascid")),
        plugin_id=str(alert.get("pluginId") or alert.get("pluginid") or "").strip() or None,
        description=str(alert.get("description") or "").strip(),
        solution=str(alert.get("solution") or "").strip(),
        reference=str(alert.get("reference") or "").strip(),
        evidence=str(alert.get("evidence") or "").strip(),
    )


class ZapScanner:
    """A thin client for a running OWASP ZAP daemon's REST API."""

    def __init__(self, zap_base: str = "http://127.0.0.1:8080",
                 api_key: str = "", timeout: float = 30.0):
        self.zap_base = zap_base.rstrip("/")
        self.api_key = api_key
        self.timeout = timeout

    # -- low-level ---------------------------------------------------------
    def _get(self, path: str, **params: Any) -> Dict[str, Any]:
        if self.api_key:
            params.setdefault("apikey", self.api_key)
        url = f"{self.zap_base}/{path.lstrip('/')}"
        try:
            resp = requests.get(url, params=params, timeout=self.timeout)
        except requests.RequestException as e:  # noqa: BLE001
            raise ZapError(f"Could not reach ZAP at {self.zap_base}: {e}") from e
        if resp.status_code != 200:
            raise ZapError(f"ZAP {path} returned HTTP {resp.status_code}: {resp.text[:200]}")
        try:
            return resp.json()
        except ValueError as e:  # noqa: BLE001
            raise ZapError(f"ZAP {path} did not return JSON: {resp.text[:200]}") from e

    # -- health ------------------------------------------------------------
    def version(self) -> str:
        """Return the ZAP version, confirming the daemon is reachable."""
        return str(self._get("JSON/core/view/version/").get("version", ""))

    # -- scanning ----------------------------------------------------------
    def _assert_safe_target(self, target: str, allow_external: bool) -> None:
        parsed = urlparse(target)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise UnsafeTargetError(f"Invalid scan target: {target!r}")
        if not allow_external and not _host_is_local_or_private(parsed.hostname):
            raise UnsafeTargetError(
                f"Refusing to scan {parsed.hostname!r}: not a loopback/private host. "
                "Set allow_external=True only with written authorisation."
            )

    def _run_and_wait(self, action_path: str, status_path: str, target: str,
                      poll_interval: float, max_wait: float, **extra: Any) -> None:
        started = self._get(action_path, url=target, **extra)
        scan_id = started.get("scan")
        if scan_id is None:
            raise ZapError(f"ZAP did not start a scan for {target}: {started}")
        deadline = time.time() + max_wait
        while time.time() < deadline:
            status = self._get(status_path, scanId=scan_id).get("status", "0")
            if str(status) == "100":
                return
            time.sleep(poll_interval)
        raise ZapError(f"ZAP scan {scan_id} did not finish within {max_wait:.0f}s")

    def spider(self, target: str, poll_interval: float = 2.0,
               max_wait: float = 180.0) -> None:
        """Crawl the target so the active scanner has URLs to test."""
        self._run_and_wait(
            "JSON/spider/action/scan/", "JSON/spider/view/status/",
            target, poll_interval, max_wait,
        )

    def active_scan(self, target: str, poll_interval: float = 3.0,
                    max_wait: float = 600.0) -> None:
        """Run ZAP's active scanner against the (already spidered) target."""
        self._run_and_wait(
            "JSON/ascan/action/scan/", "JSON/ascan/view/status/",
            target, poll_interval, max_wait,
        )

    def alerts(self, baseurl: Optional[str] = None,
               start: int = 0, count: int = 5000) -> List[ZapFinding]:
        """Fetch and normalise the alerts ZAP has recorded."""
        params: Dict[str, Any] = {"start": start, "count": count}
        if baseurl:
            params["baseurl"] = baseurl
        raw = self._get("JSON/alert/view/alerts/", **params).get("alerts", [])
        return [normalise_alert(a) for a in raw]

    def scan(self, target: str, allow_external: bool = False,
             do_spider: bool = True, do_active: bool = True) -> List[ZapFinding]:
        """Convenience: validate, (spider), (active scan), then return findings."""
        self._assert_safe_target(target, allow_external)
        self.version()  # fail fast if the daemon is not up
        if do_spider:
            self.spider(target)
        if do_active:
            self.active_scan(target)
        return self.alerts(baseurl=target)


def merge_into_result(result: Dict[str, Any], findings: List[ZapFinding]) -> Dict[str, Any]:
    """Attach ZAP findings to an assessment result dict under ``external_tools``.

    The rule results are left untouched; ZAP output is added alongside them so a
    report can present both without conflating signature-based and rule-based
    findings.
    """
    by_sev: Dict[str, int] = {}
    for f in findings:
        by_sev[f.severity.name] = by_sev.get(f.severity.name, 0) + 1
    result.setdefault("external_tools", []).append({
        "tool": "OWASP ZAP",
        "total_alerts": len(findings),
        "by_severity": by_sev,
        "alerts": [f.to_dict() for f in findings],
    })
    return result
