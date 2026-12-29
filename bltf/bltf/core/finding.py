"""Finding, severity and status types used across the framework.

A test case produces exactly one Finding. The Finding carries the metadata that
makes a report useful for a student / assessor: what the flaw is, how bad it is,
which recognised reference it maps to, and the concrete evidence that proves the
verdict.
"""
from __future__ import annotations

import enum
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional


class Severity(enum.Enum):
    """CVSS-style qualitative bands. Ordered so reports can sort by impact."""

    CRITICAL = 5
    HIGH = 4
    MEDIUM = 3
    LOW = 2
    INFO = 1

    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.name


class Status(enum.Enum):
    """Outcome of a test case against the target."""

    VULNERABLE = "VULNERABLE"          # the flaw was reproduced
    NOT_VULNERABLE = "NOT_VULNERABLE"  # the test ran and the target held up
    ERROR = "ERROR"                    # the test could not complete (setup failed)
    SKIPPED = "SKIPPED"                # preconditions not met (e.g. no admin creds)

    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.value


@dataclass
class Reference:
    """A citation to a recognised catalogue (OWASP, CWE, ...)."""

    label: str   # e.g. "CWE-840"
    title: str   # e.g. "Business Logic Errors"
    url: str = ""

    def __str__(self) -> str:  # pragma: no cover - trivial
        return f"{self.label} {self.title}".strip()


@dataclass
class Finding:
    """The result of running one test case."""

    test_id: str
    title: str
    category: str
    status: Status
    severity: Severity
    flaw: str                       # what is wrong, in plain language
    evidence: List[str] = field(default_factory=list)
    references: List[Reference] = field(default_factory=list)
    remediation: str = ""
    raw: Dict[str, Any] = field(default_factory=dict)  # structured proof (balances, http codes)
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["status"] = self.status.value
        d["severity"] = self.severity.name
        d["references"] = [
            {"label": r.label, "title": r.title, "url": r.url} for r in self.references
        ]
        return d
