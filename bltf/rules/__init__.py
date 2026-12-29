"""Configurable Business Rules Engine (Layer 3 — the core contribution).

This subpackage turns the implicit business rules of an online-banking
transaction system into *explicit, configurable, machine-checkable* rules
(BR-001 .. BR-007). For each rule the engine:

  1. reads the rule and its parameters (e.g. the transfer limit) from a
     configuration file, so an assessor can tune policy without touching code;
  2. auto-generates both *valid* scenarios (that the bank should ACCEPT) and
     *invalid* scenarios that violate the rule (that the bank should REJECT);
  3. submits each scenario to the target bank over its real HTTP API; and
  4. verifies the outcome against BOTH the HTTP response AND the resulting
     account/database state (the actual financial impact), not the status code
     alone.

A rule is reported VULNERABLE when the bank fails to enforce it — i.e. it
accepts a scenario that violates the rule, or the violating action leaves a
financial footprint (money moved that should not have).
"""
from .scenario import Expectation, Scenario, ScenarioResult, RuleResult, Verdict
from .config import RulesConfig
from .engine import RulesEngine

__all__ = [
    "Expectation",
    "Scenario",
    "ScenarioResult",
    "RuleResult",
    "Verdict",
    "RulesConfig",
    "RulesEngine",
]
