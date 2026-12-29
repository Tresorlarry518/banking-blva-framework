"""Unit tests for the engine's scenario-pass and verdict logic."""
from bltf.rules.engine import RulesEngine
from bltf.rules.rules import ALL_RULES
from bltf.rules.scenario import Expectation, ScenarioResult, Verdict


def _sr(expectation, http_accepted, state_changed, error=None):
    r = ScenarioResult(scenario_name="s", expectation=expectation,
                       http_accepted=http_accepted, state_changed=state_changed,
                       error=error)
    r.passed = RulesEngine._passed(r)
    return r


def test_accept_passes_only_when_reported_and_effected():
    assert _sr(Expectation.ACCEPT, True, True).passed is True
    assert _sr(Expectation.ACCEPT, True, False).passed is False
    assert _sr(Expectation.ACCEPT, False, True).passed is False


def test_reject_passes_only_when_blocked_and_no_state_change():
    assert _sr(Expectation.REJECT, False, False).passed is True
    assert _sr(Expectation.REJECT, True, True).passed is False
    assert _sr(Expectation.REJECT, False, True).passed is False


def test_error_never_passes():
    assert _sr(Expectation.ACCEPT, True, True, error="boom").passed is False


def test_verdict_violated_when_reject_allowed():
    scenarios = [_sr(Expectation.ACCEPT, True, True), _sr(Expectation.REJECT, True, True)]
    assert RulesEngine._verdict(scenarios) is Verdict.VIOLATED


def test_verdict_enforced_when_all_correct():
    scenarios = [_sr(Expectation.ACCEPT, True, True), _sr(Expectation.REJECT, False, False)]
    assert RulesEngine._verdict(scenarios) is Verdict.ENFORCED


def test_verdict_inconclusive_when_legit_breaks():
    scenarios = [_sr(Expectation.ACCEPT, False, False), _sr(Expectation.REJECT, False, False)]
    assert RulesEngine._verdict(scenarios) is Verdict.INCONCLUSIVE


def test_all_rules_registered_uniquely():
    ids = [r.rule_id for r in ALL_RULES]
    assert len(ids) == len(set(ids)) == 8
    assert ids[0] == "BR-001" and ids[-1] == "BR-008"


def test_every_rule_has_metadata():
    for rule_cls in ALL_RULES:
        r = rule_cls()
        assert r.rule_id and r.name and r.category
        assert r.references and r.remediation


def test_every_rule_has_a_cvss_vector():
    from bltf.core.cvss import RULE_CVSS
    for rule_cls in ALL_RULES:
        assert rule_cls.rule_id in RULE_CVSS
