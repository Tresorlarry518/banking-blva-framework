"""CVSS v3.1 base-score computation and per-rule severity scoring.

A small, dependency-free implementation of the CVSS v3.1 base metric equations
(FIRST.org specification [12]). It parses a base vector string, computes the
base score and derives the qualitative severity rating, and provides the base
vector assigned to each business rule (BR-001 .. BR-008) so the assessment can
report a standard, defensible severity score for every finding.
"""
from __future__ import annotations

import math
from typing import Dict

# -- metric weights (CVSS v3.1 specification, section 7) --------------------
_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
# Privileges Required depends on Scope.
_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_C = {"N": 0.85, "L": 0.68, "H": 0.5}


def _roundup(value: float) -> float:
    """CVSS v3.1 Appendix A roundup: ceil to one decimal, float-safe."""
    int_input = round(value * 100000)
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def severity_rating(score: float) -> str:
    """CVSS v3.1 qualitative rating for a numeric score."""
    if score == 0.0:
        return "None"
    if score < 4.0:
        return "Low"
    if score < 7.0:
        return "Medium"
    if score < 9.0:
        return "High"
    return "Critical"


def parse_vector(vector: str) -> Dict[str, str]:
    """Parse a CVSS:3.x/AV:.../... string into a metric dict."""
    parts = vector.strip().split("/")
    metrics: Dict[str, str] = {}
    for part in parts:
        if ":" not in part or part.upper().startswith("CVSS"):
            continue
        k, v = part.split(":", 1)
        metrics[k.strip().upper()] = v.strip().upper()
    required = {"AV", "AC", "PR", "UI", "S", "C", "I", "A"}
    missing = required - metrics.keys()
    if missing:
        raise ValueError(f"CVSS vector missing metrics: {sorted(missing)}")
    return metrics


def base_score(vector: str) -> float:
    """Compute the CVSS v3.1 base score for a base vector string."""
    m = parse_vector(vector)
    scope_changed = m["S"] == "C"

    iss = 1 - (1 - _CIA[m["C"]]) * (1 - _CIA[m["I"]]) * (1 - _CIA[m["A"]])
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss

    pr = (_PR_C if scope_changed else _PR_U)[m["PR"]]
    exploitability = 8.22 * _AV[m["AV"]] * _AC[m["AC"]] * pr * _UI[m["UI"]]

    if impact <= 0:
        return 0.0
    if scope_changed:
        return _roundup(min(1.08 * (impact + exploitability), 10.0))
    return _roundup(min(impact + exploitability, 10.0))


def score_and_rating(vector: str) -> Dict[str, object]:
    """Return {'vector', 'base_score', 'severity'} for a base vector."""
    score = base_score(vector)
    return {"vector": vector, "base_score": score, "severity": severity_rating(score)}


# -- CVSS base vectors assigned to each business rule -----------------------
# Rationale: all rules are remotely reachable over the API (AV:N) and require,
# at most, an ordinary authenticated customer (PR:L); BR-005 needs none (PR:N).
# The impact is confidentiality for data-exposure rules and integrity for the
# rules that let an attacker move or create money.
RULE_CVSS: Dict[str, str] = {
    "BR-001": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",  # BOLA: read another account
    "BR-002": "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:H/A:N",  # overdraft race (AC:H timing)
    "BR-003": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",  # limit bypass
    "BR-004": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",  # replay / double-spend
    "BR-005": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",  # unauth access (no privilege)
    "BR-006": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:N",  # operate another's card
    "BR-007": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",  # negative amount / re-approval
    "BR-008": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",  # mass assignment
}


def rule_cvss(rule_id: str) -> Dict[str, object]:
    """Score for a rule id; empty dict if the rule has no assigned vector."""
    vector = RULE_CVSS.get(rule_id)
    return score_and_rating(vector) if vector else {}


def enrich_result(result: Dict) -> Dict:
    """Add 'cvss' {vector, base_score, severity} to each rule in a result dict."""
    for rule in result.get("rules", []):
        cvss = rule_cvss(rule.get("rule_id", ""))
        if cvss:
            rule["cvss"] = cvss
    return result
