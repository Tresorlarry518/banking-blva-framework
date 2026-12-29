"""External tool integrations (Layer 4 of the framework).

Currently one real integration is provided: OWASP ZAP, the open-source DAST
scanner. The integration is deliberately thin — it talks to a running ZAP
daemon over its documented REST API using only the ``requests`` library, and
normalises ZAP's alerts into the same finding shape the Business Rules Engine
emits, so that signature-based (ZAP) and rule-based (bltf) findings can be
reported side by side.
"""
from .zap import (
    ZapError,
    ZapFinding,
    ZapScanner,
    normalise_alert,
    zap_risk_to_severity,
)

__all__ = [
    "ZapError",
    "ZapFinding",
    "ZapScanner",
    "normalise_alert",
    "zap_risk_to_severity",
]
