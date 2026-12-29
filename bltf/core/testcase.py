"""Base class and registry for test cases.

A test case is a small, self-contained check for one business logic flaw. It
receives a ``Context`` (a configured client plus freshly provisioned identities)
and returns a single ``Finding``. Keeping each case independent means the suite
is easy to extend for a student project: drop a new subclass in ``testcases/``
and register it.
"""
from __future__ import annotations

from typing import Callable, Dict, List, Optional, Type

from .finding import Finding, Reference, Severity, Status


class Context:
    """Shared state handed to every test case during a run."""

    def __init__(self, client, config):
        self.client = client
        self.config = config
        # Lazily provisioned, reused identities (see runner.setup()).
        self.attacker = None   # Account
        self.victim = None     # Account
        self.admin = None      # Account or None
        self.merchant_api_key = None  # str or None


class BaseTestCase:
    # Metadata — override in subclasses.
    test_id: str = ""
    title: str = ""
    category: str = ""
    severity: Severity = Severity.MEDIUM
    references: List[Reference] = []
    remediation: str = ""

    def run(self, ctx: Context) -> Finding:  # pragma: no cover - abstract
        raise NotImplementedError

    # Helpers so subclasses stay terse.
    def _finding(
        self,
        status: Status,
        flaw: str,
        evidence: Optional[List[str]] = None,
        raw: Optional[dict] = None,
        severity: Optional[Severity] = None,
        error: Optional[str] = None,
    ) -> Finding:
        return Finding(
            test_id=self.test_id,
            title=self.title,
            category=self.category,
            status=status,
            severity=severity or self.severity,
            flaw=flaw,
            evidence=evidence or [],
            references=list(self.references),
            remediation=self.remediation,
            raw=raw or {},
            error=error,
        )


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------
_REGISTRY: Dict[str, Type[BaseTestCase]] = {}


def register(cls: Type[BaseTestCase]) -> Type[BaseTestCase]:
    """Class decorator that adds a test case to the global registry."""
    if not cls.test_id:
        raise ValueError(f"{cls.__name__} must define a test_id")
    if cls.test_id in _REGISTRY:
        raise ValueError(f"duplicate test_id: {cls.test_id}")
    _REGISTRY[cls.test_id] = cls
    return cls


def all_test_cases() -> List[Type[BaseTestCase]]:
    return [_REGISTRY[k] for k in sorted(_REGISTRY)]
