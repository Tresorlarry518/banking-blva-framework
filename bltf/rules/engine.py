"""The Business Rules Engine orchestrator.

Loads the rule configuration, provisions isolated test identities, runs every
enabled rule's scenarios against the target bank, and verifies each outcome
against both the HTTP response and the resulting account/database state.
"""
from __future__ import annotations

import time
from typing import Any, Dict, List, Optional

from ..client import Account, BankClient
from ..core.finding import Severity
from .config import RulesConfig
from .probe import ApiStateProbe, DbStateProbe, StateProbe
from .rules import ALL_RULES
from .scenario import Expectation, RuleResult, ScenarioResult, Verdict


class _Env:
    """Everything a rule needs to drive the bank and read state back."""

    def __init__(self, client: BankClient, config: RulesConfig,
                 probe: StateProbe, admin: Optional[Account], base_url: str,
                 timeout: float = 15.0):
        self.client = client
        self.config = config
        self.probe = probe
        self.admin = admin
        self.base_url = base_url
        self.timeout = timeout

    def provision(self, prefix: str) -> Account:
        return self.client.provision_account(prefix)

    def anon_client(self) -> BankClient:
        """A fresh client with no cookies/headers — a truly anonymous caller.

        The shared client keeps a session cookie from the last login; an
        'unauthenticated' probe on that client would still be authenticated by
        that cookie. A clean client guarantees the request carries no identity.
        """
        return BankClient(self.base_url, self.timeout)


class RulesEngine:
    def __init__(self, base_url: str, config: RulesConfig,
                 timeout: float = 15.0, db_url: Optional[str] = None,
                 admin_username: str = "admin", admin_password: str = "admin123"):
        self.base_url = base_url.rstrip("/")
        self.config = config
        self.client = BankClient(self.base_url, timeout)
        self.db_url = db_url
        self.admin_username = admin_username
        self.admin_password = admin_password
        self._probe: Optional[StateProbe] = None
        self._admin: Optional[Account] = None

    # -- lifecycle ---------------------------------------------------------
    def preflight(self) -> None:
        resp = self.client.request("GET", "/")
        if resp.status_code >= 500:
            raise RuntimeError(
                f"Target {self.base_url} returned HTTP {resp.status_code}. "
                "Is the bank running?"
            )

    def _build_probe(self) -> StateProbe:
        if self.db_url:
            return DbStateProbe(self.db_url)
        return ApiStateProbe(self.client)

    def _login_admin(self) -> Optional[Account]:
        try:
            admin = self.client.login_account(self.admin_username, self.admin_password)
            return admin if admin.is_admin else None
        except Exception:  # noqa: BLE001
            return None

    # -- verification ------------------------------------------------------
    @staticmethod
    def _passed(res: ScenarioResult) -> bool:
        if res.error:
            return False
        if res.expectation == Expectation.ACCEPT:
            return bool(res.http_accepted) and bool(res.state_changed)
        # REJECT: the bank must neither report success nor move money.
        return (not res.http_accepted) and (not res.state_changed)

    @staticmethod
    def _verdict(scenarios: List[ScenarioResult]) -> Verdict:
        violated = any(
            s.expectation == Expectation.REJECT and not s.passed and not s.error
            for s in scenarios
        )
        if violated:
            return Verdict.VIOLATED
        legit_broke = any(
            (s.expectation == Expectation.ACCEPT and not s.passed) or s.error
            for s in scenarios
        )
        if legit_broke:
            return Verdict.INCONCLUSIVE
        return Verdict.ENFORCED

    def _run_scenarios(self, rule, env) -> List[ScenarioResult]:
        """Execute one rule's scenario set once (provisioning fresh accounts)."""
        scen_results: List[ScenarioResult] = []
        for scenario in rule.scenarios(env):
            try:
                res = scenario.run()
            except Exception as e:  # noqa: BLE001 - never let one scenario kill the run
                res = ScenarioResult(
                    scenario_name=scenario.name,
                    expectation=scenario.expectation,
                    error=repr(e),
                    evidence=[f"Scenario raised: {e!r}"],
                )
            res.passed = self._passed(res)
            scen_results.append(res)
        return scen_results

    # -- run ---------------------------------------------------------------
    def run(self, only: Optional[List[str]] = None,
            trials: int = 1) -> List[RuleResult]:
        """Assess every enabled rule.

        ``trials`` repeats each rule's scenario set that many times. Every trial
        provisions new accounts and performs new transactions, so a rule proven
        VIOLATED in N of N independent trials is stronger, reproducible evidence
        than a single run. The headline verdict is VIOLATED if the flaw appears
        in any trial, ENFORCED if every trial enforces it, otherwise
        INCONCLUSIVE; the per-trial tally is recorded on the result.
        """
        trials = max(1, int(trials))
        self.preflight()
        self._probe = self._build_probe()
        self._admin = self._login_admin()
        env = _Env(self.client, self.config, self._probe, self._admin, self.base_url)

        results: List[RuleResult] = []
        try:
            for rule_cls in ALL_RULES:
                rid = rule_cls.rule_id
                if only and rid not in only:
                    continue
                if not self.config.enabled(rid):
                    continue
                t0 = time.time()
                n_viol = n_enf = n_inc = 0
                representative: List[ScenarioResult] = []
                for i in range(trials):
                    rule = rule_cls()
                    scen_results = self._run_scenarios(rule, env)
                    v = self._verdict(scen_results)
                    if v == Verdict.VIOLATED:
                        n_viol += 1
                        # prefer a violated trial's evidence as representative
                        if not representative or n_viol == 1:
                            representative = scen_results
                    elif v == Verdict.ENFORCED:
                        n_enf += 1
                        if not representative:
                            representative = scen_results
                    else:
                        n_inc += 1
                        if not representative:
                            representative = scen_results
                # headline verdict across trials
                if n_viol:
                    verdict = Verdict.VIOLATED
                elif n_enf == trials:
                    verdict = Verdict.ENFORCED
                else:
                    verdict = Verdict.INCONCLUSIVE
                # last rule instance carries the shared metadata
                rule = rule_cls()
                results.append(RuleResult(
                    rule_id=rule.rule_id,
                    name=rule.name,
                    description=rule.description,
                    category=rule.category,
                    severity=rule.severity,
                    verdict=verdict,
                    params=self.config.rule(rid),
                    scenarios=representative,
                    references=list(rule.references),
                    remediation=rule.remediation,
                    mapped_test_cases=list(rule.mapped_test_cases),
                    duration_s=round(time.time() - t0, 3),
                    trials=trials,
                    trials_violated=n_viol,
                    trials_enforced=n_enf,
                    trials_inconclusive=n_inc,
                ))
        finally:
            if self._probe:
                self._probe.close()
        return results

    # -- summary -----------------------------------------------------------
    @staticmethod
    def summary(results: List[RuleResult]) -> Dict[str, Any]:
        counts = {v.value: 0 for v in Verdict}
        for r in results:
            counts[r.verdict.value] += 1
        trials = max((r.trials for r in results), default=1)
        return {
            "total_rules": len(results),
            "violated": counts[Verdict.VIOLATED.value],
            "enforced": counts[Verdict.ENFORCED.value],
            "inconclusive": counts[Verdict.INCONCLUSIVE.value],
            "trials": trials,
            # total independent rule-evaluations performed (rules × trials)
            "rule_evaluations": sum(r.trials for r in results),
        }
