"""Assessment runner: provisions identities, runs every test case, collects findings."""
from __future__ import annotations

import time
from typing import List, Optional

from ..client import BankClient
from ..config import Config
from .finding import Finding, Severity, Status
from .testcase import Context, all_test_cases

# Importing the test case packages registers them via the @register decorator.
from ..testcases import transfers, authorization, cards, loans, merchant, bills  # noqa: F401,E402


class AssessmentRunner:
    def __init__(self, config: Config):
        self.config = config.validate()
        self.client = BankClient(config.base_url, config.timeout)
        self.ctx = Context(self.client, self.config)

    def preflight(self) -> None:
        """Confirm the target is reachable before doing anything else."""
        resp = self.client.request("GET", "/healthz")
        if resp.status_code != 200:
            raise RuntimeError(
                f"Target {self.config.base_url} health check returned HTTP {resp.status_code}. "
                "Is vuln-bank running?"
            )

    def setup(self) -> None:
        """Provision the shared identities used by most test cases."""
        self.ctx.attacker = self.client.provision_account("attacker")
        self.ctx.victim = self.client.provision_account("victim")
        if self.config.run_admin_tests:
            try:
                self.ctx.admin = self.client.login_account(
                    self.config.admin_username, self.config.admin_password
                )
                if not self.ctx.admin.is_admin:
                    self.ctx.admin = None
            except Exception:  # noqa: BLE001
                self.ctx.admin = None
        if self.config.run_merchant_tests:
            try:
                self.ctx.merchant_api_key = self.client.provision_merchant()
            except Exception:  # noqa: BLE001
                self.ctx.merchant_api_key = None

    def run(self, only: Optional[List[str]] = None) -> List[Finding]:
        self.preflight()
        self.setup()
        findings: List[Finding] = []
        for cls in all_test_cases():
            if only and cls.test_id not in only:
                continue
            case = cls()
            t0 = time.time()
            try:
                finding = case.run(self.ctx)
            except Exception as e:  # noqa: BLE001 - a broken case must not kill the run
                finding = case._finding(Status.ERROR, "Test case raised an exception.", error=repr(e))
            finding.raw.setdefault("duration_s", round(time.time() - t0, 3))
            findings.append(finding)
        return findings
