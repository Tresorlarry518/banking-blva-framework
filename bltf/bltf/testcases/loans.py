"""Loan workflow test cases (approval integrity, input validation)."""
from __future__ import annotations

import concurrent.futures
import re
import time

from ..core import refs
from ..core.finding import Severity, Status
from ..core.testcase import BaseTestCase, Context, register

CATEGORY = "Loans"
_LOAN_ID_RE = re.compile(r'data-loan-id="(\d+)"')


def _pending_loan_ids(client, admin_token, max_pages=50):
    """Collect all pending loan ids visible in the admin panel."""
    ids = set()
    page = 1
    while page <= max_pages:
        resp = client.request("GET", f"/sup3r_s3cr3t_admin?loan_page={page}", token=admin_token)
        if resp.status_code != 200:
            break
        found = {int(x) for x in _LOAN_ID_RE.findall(resp.text)}
        if not found or found <= ids:
            ids |= found
            break
        ids |= found
        page += 1
    return ids


@register
class LoanReapprovalInflation(BaseTestCase):
    test_id = "T-LOAN-001"
    title = "Same loan approved repeatedly inflates balance (workflow/race)"
    category = CATEGORY
    severity = Severity.CRITICAL
    references = [refs.CWE_841, refs.CWE_362, refs.A04, refs.WSTG_BUSL_06]
    remediation = (
        "Make approval idempotent: only credit when the loan is still 'pending', and flip the "
        "status and credit the balance in one atomic, row-locked transaction."
    )

    def run(self, ctx: Context):
        if not ctx.admin:
            return self._finding(Status.SKIPPED, "No admin credentials; cannot exercise loan approval.")
        c = ctx.client
        try:
            borrower = c.provision_account("loan_user")
        except Exception as e:  # noqa: BLE001
            return self._finding(Status.ERROR, "Could not provision borrower.", error=str(e))

        loan_amount = 500.0
        before_ids = _pending_loan_ids(c, ctx.admin.token)
        req = c.request_loan(borrower.token, loan_amount)
        if req.status_code != 200:
            return self._finding(Status.ERROR, "Loan request failed.", error=req.text[:200])
        time.sleep(0.3)
        after_ids = _pending_loan_ids(c, ctx.admin.token)
        new_ids = sorted(after_ids - before_ids)
        if not new_ids:
            return self._finding(Status.ERROR, "Could not discover the new loan id from the admin panel.")
        loan_id = new_ids[-1]

        bal_before = c.balance_of(borrower.account_number)
        n = max(2, ctx.config.race_threads)

        def approve(_):
            r = c.approve_loan(ctx.admin.token, loan_id)
            try:
                return (r.json() or {}).get("status")
            except Exception:  # noqa: BLE001
                return None

        with concurrent.futures.ThreadPoolExecutor(max_workers=n) as pool:
            statuses = list(pool.map(approve, range(n)))
        successes = sum(1 for s in statuses if s == "success")
        bal_after = c.balance_of(borrower.account_number)
        credited = (bal_after or 0) - (bal_before or 0)
        ev = [
            f"Borrower requested a {loan_amount} loan (id={loan_id}).",
            f"Fired {n} concurrent approvals; {successes} reported success.",
            f"Borrower balance {bal_before} -> {bal_after} (credited {credited}).",
        ]
        raw = {"loan_id": loan_id, "amount": loan_amount, "successes": successes,
               "balance": [bal_before, bal_after], "credited": credited}
        if credited > loan_amount * 1.5:
            return self._finding(
                Status.VULNERABLE,
                "Approving one loan more than once credits the balance each time. Approval does "
                "not check whether the loan is already approved, and the status flip + credit are "
                "not atomic, so a single loan can be cashed out many times over.", ev, raw,
            )
        return self._finding(Status.NOT_VULNERABLE, "Loan was credited at most once.", ev, raw)


@register
class NegativeLoanRejected(BaseTestCase):
    test_id = "T-LOAN-002"
    title = "Loan input validation (negative / zero amount)"
    category = CATEGORY
    severity = Severity.INFO
    references = [refs.CWE_20, refs.WSTG_BUSL_01]
    remediation = "Keep rejecting non-positive loan amounts server-side."

    def run(self, ctx: Context):
        c = ctx.client
        neg = c.request_loan(ctx.attacker.token, -1000.0)
        zero = c.request_loan(ctx.attacker.token, 0.0)
        neg_ok = neg.status_code == 200 and (neg.json() or {}).get("status") == "success"
        zero_ok = zero.status_code == 200 and (zero.json() or {}).get("status") == "success"
        ev = [
            f"request_loan(-1000) -> HTTP {neg.status_code}: {neg.text[:100]}",
            f"request_loan(0) -> HTTP {zero.status_code}: {zero.text[:100]}",
        ]
        raw = {"negative_accepted": neg_ok, "zero_accepted": zero_ok}
        if neg_ok or zero_ok:
            return self._finding(
                Status.VULNERABLE,
                "Non-positive loan amounts are accepted.", ev, raw, severity=Severity.MEDIUM,
            )
        # Demonstrates the framework also confirms controls that *are* in place.
        return self._finding(
            Status.NOT_VULNERABLE,
            "Negative and zero loan amounts are correctly rejected by server-side validation.",
            ev, raw,
        )
