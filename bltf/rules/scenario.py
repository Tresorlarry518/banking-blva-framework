"""Data types for the Business Rules Engine.

Kept deliberately small and framework-agnostic so the FastAPI layer (Layer 2)
can serialise them directly to JSON for the React dashboard (Layer 1).
"""
from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

from ..core.finding import Reference, Severity


class Expectation(enum.Enum):
    """What a well-behaved bank should do with a scenario."""

    ACCEPT = "ACCEPT"   # a legitimate transaction — should go through
    REJECT = "REJECT"   # a rule-violating transaction — should be refused

    def __str__(self) -> str:  # pragma: no cover
        return self.value


class Verdict(enum.Enum):
    """Outcome of checking one rule against the target."""

    ENFORCED = "ENFORCED"            # every scenario behaved as it should
    VIOLATED = "VIOLATED"            # the bank let a rule-breaking scenario through
    INCONCLUSIVE = "INCONCLUSIVE"    # a legitimate scenario failed / setup problem

    def __str__(self) -> str:  # pragma: no cover
        return self.value


@dataclass
class Scenario:
    """One concrete, executable probe of a business rule.

    ``run`` performs the scenario end to end and returns a ``ScenarioResult``.
    It is a closure built by the rule so that each scenario carries its own
    setup, action and state oracle.
    """

    rule_id: str
    name: str
    description: str
    expectation: Expectation
    run: Callable[[], "ScenarioResult"]
    valid: bool = True  # True = legitimate (ACCEPT), False = rule-violating (REJECT)


@dataclass
class ScenarioResult:
    """The evidence gathered from executing one scenario."""

    scenario_name: str
    expectation: Expectation
    http_status: Optional[int] = None
    http_accepted: Optional[bool] = None   # did the API report success?
    state_changed: Optional[bool] = None    # did money/state actually move?
    # True when the bank behaved correctly for THIS scenario.
    passed: bool = False
    evidence: List[str] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)
    error: Optional[str] = None


@dataclass
class RuleResult:
    """Aggregated outcome for one business rule across all its scenarios."""

    rule_id: str
    name: str
    description: str
    category: str
    severity: Severity
    verdict: Verdict
    params: Dict[str, Any] = field(default_factory=dict)
    scenarios: List[ScenarioResult] = field(default_factory=list)
    references: List[Reference] = field(default_factory=list)
    remediation: str = ""
    mapped_test_cases: List[str] = field(default_factory=list)
    duration_s: float = 0.0
    # Repeated-trial evidence: each trial provisions fresh accounts and new
    # transactions, so a flaw proven in N of N independent trials is stronger
    # evidence than a single run. ``trials`` == 1 for a classic single run.
    trials: int = 1
    trials_violated: int = 0
    trials_enforced: int = 0
    trials_inconclusive: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "description": self.description,
            "category": self.category,
            "severity": self.severity.name,
            "verdict": self.verdict.value,
            "params": self.params,
            "remediation": self.remediation,
            "mapped_test_cases": self.mapped_test_cases,
            "duration_s": self.duration_s,
            "trials": self.trials,
            "trials_violated": self.trials_violated,
            "trials_enforced": self.trials_enforced,
            "trials_inconclusive": self.trials_inconclusive,
            "references": [
                {"label": r.label, "title": r.title, "url": r.url} for r in self.references
            ],
            "scenarios": [
                {
                    "scenario_name": s.scenario_name,
                    "expectation": s.expectation.value,
                    "http_status": s.http_status,
                    "http_accepted": s.http_accepted,
                    "state_changed": s.state_changed,
                    "passed": s.passed,
                    "evidence": s.evidence,
                    "raw": s.raw,
                    "error": s.error,
                }
                for s in self.scenarios
            ],
        }
