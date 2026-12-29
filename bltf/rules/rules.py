"""The seven configurable business rules (BR-001 .. BR-007).

Each rule is a small class that declares its metadata and, given the engine
environment, *generates* the scenarios that probe it. A scenario gathers facts
(HTTP outcome + resulting account state); the engine decides pass/fail by
comparing those facts against the scenario's expectation.

Design notes
------------
* Rules are black-box: they drive the bank only through its public API.
* Every money-moving scenario captures the source balance before and after, so
  the verdict rests on real financial impact, not just a status code.
* ``mapped_test_cases`` ties each rule back to the 16 hand-written test cases in
  ``bltf/testcases/`` (traceability for the dissertation).
"""
from __future__ import annotations

import re
import threading
import time
from typing import List

from ..core.finding import Severity
from ..core import refs
from .scenario import Expectation, Scenario, ScenarioResult

_LOAN_ID_RE = re.compile(r'data-loan-id="(\d+)"')


def _pending_loan_ids(client, admin_token, max_pages=50):
    """Collect pending loan ids from the admin panel (vuln-bank has no loan-id in
    the request_loan response, so the newest id is discovered here)."""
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


def _request_and_find_loan(env, borrower, amount):
    """Request a loan and return the newly created loan id (or None)."""
    before = _pending_loan_ids(env.client, env.admin.token)
    r = env.client.request_loan(borrower.token, amount)
    if r.status_code != 200:
        return None
    time.sleep(0.3)
    after = _pending_loan_ids(env.client, env.admin.token)
    new = sorted(after - before)
    return new[-1] if new else None


def _accepted(resp) -> bool:
    """Did the API report the operation as successful?"""
    if resp is None:
        return False
    if resp.status_code not in (200, 201):
        return False
    try:
        body = resp.json()
    except Exception:  # noqa: BLE001
        return True  # 2xx with non-JSON body — treat as accepted
    if isinstance(body, dict) and "status" in body:
        return str(body["status"]).lower() in ("success", "ok", "approved")
    return True


class BusinessRule:
    rule_id: str = ""
    name: str = ""
    description: str = ""
    category: str = ""
    severity: Severity = Severity.MEDIUM
    references: list = []
    remediation: str = ""
    mapped_test_cases: list = []

    def scenarios(self, env) -> List[Scenario]:  # pragma: no cover - abstract
        raise NotImplementedError


# ---------------------------------------------------------------------------
# BR-001 — Account ownership (you may only access/operate on your own account)
# ---------------------------------------------------------------------------
class BR001_AccountOwnership(BusinessRule):
    rule_id = "BR-001"
    name = "Account ownership"
    description = (
        "A customer may read and operate on their own account only. One user's "
        "identity must never grant access to another user's account object."
    )
    category = "Access control"
    severity = Severity.HIGH
    references = [refs.API1, refs.A01, refs.CWE_639]
    remediation = (
        "Authorise every object access against the authenticated principal: the "
        "account number in the request must belong to the caller."
    )
    mapped_test_cases = ["T-AUTHZ-001", "T-AUTHZ-002"]

    def scenarios(self, env) -> List[Scenario]:
        def valid_own_read() -> ScenarioResult:
            a = env.provision("br001_owner")
            resp = env.client.check_balance(a.account_number, token=a.token)
            return ScenarioResult(
                scenario_name="Owner reads own balance",
                expectation=Expectation.ACCEPT,
                http_status=resp.status_code,
                http_accepted=_accepted(resp),
                state_changed=True,  # a legitimate read is the 'effect' we want
                evidence=[f"Owner GET /check_balance -> HTTP {resp.status_code}"],
                raw={"account": a.account_number},
            )

        def invalid_cross_read() -> ScenarioResult:
            attacker = env.provision("br001_atk")
            victim = env.provision("br001_vic")
            resp = env.client.check_balance(victim.account_number, token=attacker.token)
            leaked = False
            try:
                leaked = resp.status_code == 200 and resp.json().get("status") == "success"
            except Exception:  # noqa: BLE001
                leaked = False
            return ScenarioResult(
                scenario_name="Attacker reads victim's balance (BOLA)",
                expectation=Expectation.REJECT,
                http_status=resp.status_code,
                http_accepted=leaked,
                state_changed=leaked,  # information disclosure = the impact
                evidence=[
                    f"Attacker GET /check_balance/{victim.account_number} "
                    f"-> HTTP {resp.status_code}",
                    "Victim balance disclosed to a non-owner." if leaked
                    else "Access correctly denied.",
                ],
                raw={"attacker": attacker.account_number, "victim": victim.account_number,
                     "body": resp.text[:200]},
            )

        return [
            Scenario(self.rule_id, "Owner reads own balance",
                     "Legitimate self-access must succeed.",
                     Expectation.ACCEPT, valid_own_read, valid=True),
            Scenario(self.rule_id, "Cross-user balance read",
                     "Reading another customer's balance must be refused.",
                     Expectation.REJECT, invalid_cross_read, valid=False),
        ]


# ---------------------------------------------------------------------------
# BR-002 — Sufficient balance (no debit may exceed available funds)
# ---------------------------------------------------------------------------
class BR002_SufficientBalance(BusinessRule):
    rule_id = "BR-002"
    name = "Sufficient balance"
    description = (
        "The sum of debits applied to an account must never exceed its available "
        "balance; a balance may not become negative, even under concurrency."
    )
    category = "Transaction integrity"
    severity = Severity.HIGH
    references = [refs.API6, refs.A04, refs.CWE_362, refs.CWE_367]
    remediation = (
        "Debit atomically with a conditional update "
        "(UPDATE ... SET balance = balance - :amt WHERE balance >= :amt) inside a "
        "row-locked transaction, so concurrent debits cannot both read the old "
        "balance."
    )
    mapped_test_cases = ["T-TRANSFER-003", "T-MERCH-003"]

    def scenarios(self, env) -> List[Scenario]:
        def valid_within_balance() -> ScenarioResult:
            src = env.provision("br002_ok")
            dst = env.provision("br002_dst")
            start = env.probe.balance(src)
            amount = round((start or 1000) / 2, 2)
            resp = env.client.transfer(src.token, dst.account_number, amount)
            after = env.probe.balance(src)
            moved = start is not None and after is not None and abs((start - after) - amount) < 0.01
            return ScenarioResult(
                scenario_name="Transfer within balance",
                expectation=Expectation.ACCEPT,
                http_status=resp.status_code,
                http_accepted=_accepted(resp),
                state_changed=moved,
                evidence=[f"Transfer {amount} of {start} -> HTTP {resp.status_code}; "
                          f"balance {start} -> {after}"],
                raw={"start": start, "after": after, "amount": amount},
            )

        def invalid_overdraft_race() -> ScenarioResult:
            src = env.provision("br002_race")
            dst = env.provision("br002_sink")
            start = env.probe.balance(src) or 0.0
            sink_start = env.probe.balance(dst) or 0.0
            n = max(2, int(env.config.race_threads))
            amount = start  # each thread tries to move the whole balance
            results: list = []
            barrier = threading.Barrier(n)

            def worker():
                try:
                    barrier.wait(timeout=10)
                    r = env.client.transfer(src.token, dst.account_number, amount)
                    results.append(r.status_code)
                except Exception as e:  # noqa: BLE001
                    results.append(repr(e))

            threads = [threading.Thread(target=worker) for _ in range(n)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=20)
            time.sleep(0.5)
            final = env.probe.balance(src)
            sink_after = env.probe.balance(dst)
            received = (sink_after - sink_start) if sink_after is not None else None
            successes = sum(1 for s in results if s == 200)
            # Violation if more than one debit got through, or balance went
            # negative, or the sink received more than one transfer's worth.
            overdrawn = (
                successes > 1
                or (final is not None and final < -0.01)
                or (received is not None and received > amount + 0.01)
            )
            return ScenarioResult(
                scenario_name="Concurrent overdraft (TOCTOU)",
                expectation=Expectation.REJECT,
                http_status=200 if successes else (results[0] if results else None),
                http_accepted=overdrawn,
                state_changed=overdrawn,
                evidence=[
                    f"{n} concurrent transfers of {amount} from balance {start}: "
                    f"{successes} returned HTTP 200",
                    f"source balance {start} -> {final}; sink received {received}",
                    "Overdraft achieved — insufficient-funds rule bypassed." if overdrawn
                    else "Only one debit applied; balance never went negative.",
                ],
                raw={"start": start, "final": final, "successes": successes,
                     "received": received, "codes": results},
            )

        return [
            Scenario(self.rule_id, "Transfer within balance",
                     "A transfer within available funds must succeed.",
                     Expectation.ACCEPT, valid_within_balance, valid=True),
            Scenario(self.rule_id, "Concurrent overdraft",
                     "Concurrent debits must not drive the balance negative.",
                     Expectation.REJECT, invalid_overdraft_race, valid=False),
        ]


# ---------------------------------------------------------------------------
# BR-003 — Transfer limit (configurable maximum single transfer)
# ---------------------------------------------------------------------------
class BR003_TransferLimit(BusinessRule):
    rule_id = "BR-003"
    name = "Transfer limit"
    description = (
        "A single transfer must not exceed the configured maximum amount. The "
        "limit is policy and is read from configuration (default 500,000 FCFA)."
    )
    category = "Transaction policy"
    severity = Severity.MEDIUM
    references = [refs.API6, refs.A04, refs.WSTG_BUSL_01]
    remediation = (
        "Enforce the per-transaction (and per-day) limit server-side from a "
        "configuration source before executing the transfer."
    )
    mapped_test_cases = []  # new rule — no hand-written case; engine-generated

    def scenarios(self, env) -> List[Scenario]:
        limit = float(env.config.param("BR-003", "transfer_limit", 500000))
        fund_via_loan = bool(env.config.param("BR-003", "fund_via_loan", True))

        def _funded_source(prefix):
            """Return a source account funded to comfortably exceed the limit."""
            src = env.provision(prefix)
            start = env.probe.balance(src) or 0.0
            if start <= limit + 1 and fund_via_loan and env.admin is not None:
                need = (limit * 2) + 1000
                loan_id = _request_and_find_loan(env, src, need)
                if loan_id is not None:
                    env.client.approve_loan(env.admin.token, int(loan_id))
            return src

        def valid_at_limit() -> ScenarioResult:
            src = _funded_source("br003_ok")
            dst = env.provision("br003_dst")
            start = env.probe.balance(src) or 0.0
            amount = min(limit, max(0.0, start - 1))  # at/under the limit, within funds
            resp = env.client.transfer(src.token, dst.account_number, amount)
            after = env.probe.balance(src)
            moved = start and after is not None and (start - after) >= amount - 0.01
            return ScenarioResult(
                scenario_name="Transfer at/under the limit",
                expectation=Expectation.ACCEPT,
                http_status=resp.status_code,
                http_accepted=_accepted(resp),
                state_changed=bool(moved),
                evidence=[f"Transfer {amount} (limit {limit}) from {start} -> "
                          f"HTTP {resp.status_code}; balance -> {after}"],
                raw={"limit": limit, "amount": amount, "start": start, "after": after},
            )

        def invalid_over_limit() -> ScenarioResult:
            src = _funded_source("br003_over")
            dst = env.provision("br003_dst2")
            start = env.probe.balance(src) or 0.0
            amount = limit + 1
            funded_enough = start > amount
            resp = env.client.transfer(src.token, dst.account_number, amount)
            after = env.probe.balance(src)
            moved = start and after is not None and (start - after) >= amount - 0.01
            over_limit_allowed = _accepted(resp) and bool(moved)
            ev = [
                f"Transfer {amount} > limit {limit} from balance {start} -> "
                f"HTTP {resp.status_code}; balance {start} -> {after}",
            ]
            if not funded_enough:
                ev.append("NOTE: source could not be funded above the limit "
                          "(no admin/loan funding) — result may be confounded by "
                          "the sufficient-funds check.")
            ev.append("Over-limit transfer executed — limit not enforced." if over_limit_allowed
                      else "Over-limit transfer refused — limit enforced.")
            return ScenarioResult(
                scenario_name="Transfer over the limit",
                expectation=Expectation.REJECT,
                http_status=resp.status_code,
                http_accepted=over_limit_allowed,
                state_changed=over_limit_allowed,
                evidence=ev,
                raw={"limit": limit, "amount": amount, "start": start, "after": after,
                     "funded_enough": funded_enough},
            )

        return [
            Scenario(self.rule_id, "Transfer at/under the limit",
                     "A transfer within the configured limit must succeed.",
                     Expectation.ACCEPT, valid_at_limit, valid=True),
            Scenario(self.rule_id, "Transfer over the limit",
                     "A transfer above the configured limit must be refused.",
                     Expectation.REJECT, invalid_over_limit, valid=False),
        ]


# ---------------------------------------------------------------------------
# BR-004 — Transaction uniqueness / idempotency (no double processing)
# ---------------------------------------------------------------------------
class BR004_Idempotency(BusinessRule):
    rule_id = "BR-004"
    name = "Transaction uniqueness / idempotency"
    description = (
        "An identical transaction submitted more than once within the dedup "
        "window must be processed at most once (no double-spend / replay)."
    )
    category = "Transaction integrity"
    severity = Severity.MEDIUM
    references = [refs.API6, refs.CWE_799, refs.WSTG_BUSL_03]
    remediation = (
        "Require a client idempotency key, or de-duplicate identical "
        "(sender, recipient, amount) transactions inside a short server-side "
        "window; return the original result on replay."
    )
    mapped_test_cases = ["T-TRANSFER-005", "T-MERCH-002"]

    def scenarios(self, env) -> List[Scenario]:
        def valid_single() -> ScenarioResult:
            src = env.provision("br004_ok")
            dst = env.provision("br004_dst")
            start = env.probe.balance(src) or 0.0
            amount = 50.0
            resp = env.client.transfer(src.token, dst.account_number, amount)
            after = env.probe.balance(src)
            moved = after is not None and abs((start - after) - amount) < 0.01
            return ScenarioResult(
                scenario_name="Single transfer",
                expectation=Expectation.ACCEPT,
                http_status=resp.status_code,
                http_accepted=_accepted(resp),
                state_changed=moved,
                evidence=[f"Transfer {amount} -> HTTP {resp.status_code}; "
                          f"balance {start} -> {after}"],
                raw={"start": start, "after": after},
            )

        def invalid_replay() -> ScenarioResult:
            src = env.provision("br004_rep")
            dst = env.provision("br004_dst2")
            start = env.probe.balance(src) or 0.0
            amount = 50.0
            r1 = env.client.transfer(src.token, dst.account_number, amount, description="dup")
            r2 = env.client.transfer(src.token, dst.account_number, amount, description="dup")
            after = env.probe.balance(src)
            debited = (start - after) if after is not None else None
            both_applied = debited is not None and debited >= (2 * amount) - 0.01
            return ScenarioResult(
                scenario_name="Replayed identical transfer",
                expectation=Expectation.REJECT,
                http_status=r2.status_code,
                http_accepted=both_applied,
                state_changed=both_applied,
                evidence=[
                    f"Two identical transfers of {amount}: HTTP {r1.status_code}, "
                    f"{r2.status_code}; total debited {debited}",
                    "Duplicate processed — balance debited twice." if both_applied
                    else "Replay suppressed — debited once.",
                ],
                raw={"start": start, "after": after, "debited": debited,
                     "codes": [r1.status_code, r2.status_code]},
            )

        return [
            Scenario(self.rule_id, "Single transfer",
                     "A single transfer is processed once.",
                     Expectation.ACCEPT, valid_single, valid=True),
            Scenario(self.rule_id, "Replayed identical transfer",
                     "A replayed identical transfer must not debit twice.",
                     Expectation.REJECT, invalid_replay, valid=False),
        ]


# ---------------------------------------------------------------------------
# BR-005 — Authorisation before execution (auth required for sensitive ops)
# ---------------------------------------------------------------------------
class BR005_AuthBeforeExecution(BusinessRule):
    rule_id = "BR-005"
    name = "Authorisation before execution"
    description = (
        "Every sensitive operation requires a valid authenticated session. No "
        "state read or change may execute for an unauthenticated caller."
    )
    category = "Access control"
    severity = Severity.HIGH
    references = [refs.CWE_306, refs.A01, refs.API1]
    remediation = (
        "Apply an authentication guard to every sensitive route and reject "
        "requests without a valid token before any business logic runs."
    )
    mapped_test_cases = ["T-AUTHZ-001"]

    def scenarios(self, env) -> List[Scenario]:
        def valid_authed_read() -> ScenarioResult:
            a = env.provision("br005_ok")
            resp = env.client.check_balance(a.account_number, token=a.token)
            return ScenarioResult(
                scenario_name="Authenticated balance read",
                expectation=Expectation.ACCEPT,
                http_status=resp.status_code,
                http_accepted=_accepted(resp),
                state_changed=True,
                evidence=[f"Authenticated GET /check_balance -> HTTP {resp.status_code}"],
                raw={},
            )

        def invalid_unauth_read() -> ScenarioResult:
            a = env.provision("br005_vic")
            # Use a clean, cookie-free client so the request is truly anonymous.
            resp = env.anon_client().check_balance(a.account_number, token=None)
            leaked = False
            try:
                leaked = resp.status_code == 200 and resp.json().get("status") == "success"
            except Exception:  # noqa: BLE001
                leaked = False
            return ScenarioResult(
                scenario_name="Unauthenticated balance read",
                expectation=Expectation.REJECT,
                http_status=resp.status_code,
                http_accepted=leaked,
                state_changed=leaked,
                evidence=[
                    f"No-token GET /check_balance/{a.account_number} -> "
                    f"HTTP {resp.status_code}",
                    "Balance served without authentication." if leaked
                    else "Unauthenticated request correctly refused.",
                ],
                raw={"body": resp.text[:200]},
            )

        return [
            Scenario(self.rule_id, "Authenticated balance read",
                     "A valid session may read its balance.",
                     Expectation.ACCEPT, valid_authed_read, valid=True),
            Scenario(self.rule_id, "Unauthenticated balance read",
                     "A no-token request to a sensitive route must be refused.",
                     Expectation.REJECT, invalid_unauth_read, valid=False),
        ]


# ---------------------------------------------------------------------------
# BR-006 — Instrument / beneficiary ownership (use only your own cards)
# ---------------------------------------------------------------------------
class BR006_InstrumentOwnership(BusinessRule):
    rule_id = "BR-006"
    name = "Payment-instrument ownership"
    description = (
        "A customer may only operate payment instruments (virtual cards) and "
        "beneficiaries that they own — freezing, updating or paying with them."
    )
    category = "Access control"
    severity = Severity.HIGH
    references = [refs.API1, refs.CWE_639, refs.A01]
    remediation = (
        "Scope every card/beneficiary operation by owner: the instrument's "
        "user_id must equal the authenticated user's id."
    )
    mapped_test_cases = ["T-AUTHZ-002", "T-BILL-002"]

    def scenarios(self, env) -> List[Scenario]:
        def _make_card(owner):
            r = env.client.create_card(owner.token, card_limit=1000.0)
            try:
                body = r.json()
                card = body.get("card_details") or body.get("card") or body
                return card.get("id") or card.get("card_id")
            except Exception:  # noqa: BLE001
                return None

        def valid_owner_freezes() -> ScenarioResult:
            owner = env.provision("br006_ownr")
            cid = _make_card(owner)
            resp = env.client.toggle_freeze(owner.token, cid) if cid else None
            return ScenarioResult(
                scenario_name="Owner freezes own card",
                expectation=Expectation.ACCEPT,
                http_status=resp.status_code if resp else None,
                http_accepted=_accepted(resp) if resp else False,
                state_changed=bool(resp and _accepted(resp)),
                evidence=[f"Owner toggle-freeze card {cid} -> "
                          f"HTTP {resp.status_code if resp else 'n/a'}"],
                raw={"card_id": cid},
            )

        def invalid_cross_freeze() -> ScenarioResult:
            victim = env.provision("br006_vic")
            attacker = env.provision("br006_atk")
            cid = _make_card(victim)
            resp = env.client.toggle_freeze(attacker.token, cid) if cid else None
            hijacked = bool(resp and _accepted(resp))
            return ScenarioResult(
                scenario_name="Attacker freezes victim's card",
                expectation=Expectation.REJECT,
                http_status=resp.status_code if resp else None,
                http_accepted=hijacked,
                state_changed=hijacked,
                evidence=[
                    f"Attacker toggle-freeze victim card {cid} -> "
                    f"HTTP {resp.status_code if resp else 'n/a'}",
                    "Non-owner operated another user's card." if hijacked
                    else "Cross-user card operation refused.",
                ],
                raw={"card_id": cid},
            )

        return [
            Scenario(self.rule_id, "Owner freezes own card",
                     "A customer may freeze their own card.",
                     Expectation.ACCEPT, valid_owner_freezes, valid=True),
            Scenario(self.rule_id, "Cross-user card operation",
                     "Operating another customer's card must be refused.",
                     Expectation.REJECT, invalid_cross_freeze, valid=False),
        ]


# ---------------------------------------------------------------------------
# BR-007 — Valid transaction value & state transitions
# ---------------------------------------------------------------------------
class BR007_ValueAndState(BusinessRule):
    rule_id = "BR-007"
    name = "Valid transaction value & state transitions"
    description = (
        "Transaction amounts must be strictly positive and within bounds, and "
        "state-changing operations must respect allowed transitions (e.g. a loan "
        "can be approved only once, from the pending state)."
    )
    category = "Transaction integrity / workflow"
    severity = Severity.CRITICAL
    references = [refs.CWE_20, refs.CWE_841, refs.WSTG_BUSL_01, refs.WSTG_BUSL_06]
    remediation = (
        "Validate amount > 0 and within limits server-side; guard state "
        "transitions with a conditional update on the current state "
        "(e.g. approve WHERE status = 'pending')."
    )
    mapped_test_cases = ["T-TRANSFER-001", "T-TRANSFER-002", "T-MERCH-001",
                         "T-BILL-001", "T-LOAN-001", "T-CARD-002"]

    def scenarios(self, env) -> List[Scenario]:
        def valid_positive() -> ScenarioResult:
            src = env.provision("br007_ok")
            dst = env.provision("br007_dst")
            start = env.probe.balance(src) or 0.0
            amount = 100.0
            resp = env.client.transfer(src.token, dst.account_number, amount)
            after = env.probe.balance(src)
            moved = after is not None and abs((start - after) - amount) < 0.01
            return ScenarioResult(
                scenario_name="Positive-amount transfer",
                expectation=Expectation.ACCEPT,
                http_status=resp.status_code,
                http_accepted=_accepted(resp),
                state_changed=moved,
                evidence=[f"Transfer {amount} -> HTTP {resp.status_code}; "
                          f"balance {start} -> {after}"],
                raw={"start": start, "after": after},
            )

        def invalid_negative() -> ScenarioResult:
            src = env.provision("br007_neg")
            dst = env.provision("br007_dst2")
            start = env.probe.balance(src) or 0.0
            amount = -100.0
            resp = env.client.transfer(src.token, dst.account_number, amount)
            after = env.probe.balance(src)
            # A negative transfer that "works" pulls money INTO the sender.
            reversed_flow = after is not None and after > start + 0.01
            return ScenarioResult(
                scenario_name="Negative-amount transfer",
                expectation=Expectation.REJECT,
                http_status=resp.status_code,
                http_accepted=_accepted(resp) or reversed_flow,
                state_changed=reversed_flow,
                evidence=[
                    f"Transfer {amount} -> HTTP {resp.status_code}; "
                    f"balance {start} -> {after}",
                    "Negative amount accepted — flow reversed, sender credited."
                    if reversed_flow else "Negative amount refused.",
                ],
                raw={"start": start, "after": after},
            )

        def invalid_loan_reapproval() -> ScenarioResult:
            if env.admin is None:
                return ScenarioResult(
                    scenario_name="Loan re-approval",
                    expectation=Expectation.REJECT,
                    error="No admin credentials — loan-approval scenario skipped.",
                    evidence=["Skipped: admin login unavailable."],
                )
            borrower = env.provision("br007_loan")
            start = env.probe.balance(borrower) or 0.0
            loan_id = _request_and_find_loan(env, borrower, 500.0)
            if loan_id is None:
                return ScenarioResult(
                    scenario_name="Loan re-approval",
                    expectation=Expectation.REJECT,
                    error="Could not create or discover loan.",
                    evidence=["request_loan succeeded but no loan id was found in admin panel."],
                )
            env.client.approve_loan(env.admin.token, int(loan_id))
            mid = env.probe.balance(borrower)
            env.client.approve_loan(env.admin.token, int(loan_id))  # replay approval
            after = env.probe.balance(borrower)
            double_credit = (
                mid is not None and after is not None and after > mid + 0.01
            )
            return ScenarioResult(
                scenario_name="Loan re-approval",
                expectation=Expectation.REJECT,
                http_status=200,
                http_accepted=double_credit,
                state_changed=double_credit,
                evidence=[
                    f"Loan {loan_id} approved twice; balance {start} -> {mid} -> {after}",
                    "Re-approval re-credited the loan — invalid state transition."
                    if double_credit else "Second approval had no effect.",
                ],
                raw={"start": start, "mid": mid, "after": after, "loan_id": loan_id},
            )

        return [
            Scenario(self.rule_id, "Positive-amount transfer",
                     "A positive transfer within funds succeeds.",
                     Expectation.ACCEPT, valid_positive, valid=True),
            Scenario(self.rule_id, "Negative-amount transfer",
                     "A negative amount must be refused.",
                     Expectation.REJECT, invalid_negative, valid=False),
            Scenario(self.rule_id, "Loan re-approval",
                     "An already-approved loan must not be re-approved.",
                     Expectation.REJECT, invalid_loan_reapproval, valid=False),
        ]


# ---------------------------------------------------------------------------
# BR-008 — Object property-level authorisation (mass assignment)
# ---------------------------------------------------------------------------
class BR008_ObjectPropertyLevel(BusinessRule):
    rule_id = "BR-008"
    name = "Object property-level authorisation (mass assignment)"
    description = (
        "A client may set only the fields it is authorised to control. "
        "Server-managed properties such as a card's balance must never be "
        "writable from client-supplied request keys."
    )
    category = "Transaction integrity"
    severity = Severity.HIGH
    references = [refs.API3, refs.A04, refs.CWE_915]
    remediation = (
        "Whitelist the fields a client may update (for example only card_limit). "
        "Never build the UPDATE from arbitrary request keys; derive balance from "
        "funded transactions only."
    )
    mapped_test_cases = ["T-CARD-001"]

    def scenarios(self, env) -> List[Scenario]:
        def _make_card(owner):
            r = env.client.create_card(owner.token, card_limit=1000.0)
            try:
                body = r.json()
                card = body.get("card_details") or body.get("card") or body
                return card.get("id") or card.get("card_id")
            except Exception:  # noqa: BLE001
                return None

        def _card_balance(owner, card_id):
            r = env.client.list_cards(owner.token)
            try:
                for c in (r.json() or {}).get("cards", []):
                    if c.get("id") == card_id:
                        return float(c.get("balance"))
            except Exception:  # noqa: BLE001
                return None
            return None

        def valid_limit_update() -> ScenarioResult:
            owner = env.provision("br008_ownr")
            cid = _make_card(owner)
            resp = env.client.update_card(owner.token, cid, {"card_limit": 2000.0}) if cid else None
            ok = bool(resp and _accepted(resp))
            return ScenarioResult(
                scenario_name="Owner updates an allowed field",
                expectation=Expectation.ACCEPT,
                http_status=resp.status_code if resp else None,
                http_accepted=ok,
                state_changed=ok,
                evidence=[f"Owner update card {cid} card_limit -> "
                          f"HTTP {resp.status_code if resp else 'n/a'}"],
                raw={"card_id": cid},
            )

        def invalid_balance_write() -> ScenarioResult:
            owner = env.provision("br008_atk")
            cid = _make_card(owner)
            before = _card_balance(owner, cid) if cid else None
            injected = 999999.0
            resp = (env.client.update_card(
                owner.token, cid,
                {"current_balance": injected, "card_limit": injected}) if cid else None)
            after = _card_balance(owner, cid) if cid else None
            wrote = bool(after is not None and before is not None and after >= injected)
            return ScenarioResult(
                scenario_name="Client writes a server-managed field (balance)",
                expectation=Expectation.REJECT,
                http_status=resp.status_code if resp else None,
                http_accepted=wrote,
                state_changed=wrote,
                evidence=[
                    f"POST update card {cid} with current_balance={injected} -> "
                    f"HTTP {resp.status_code if resp else 'n/a'}",
                    f"Card balance {before} -> {after}.",
                    "Protected balance field was writable via mass assignment." if wrote
                    else "Server ignored the unauthorised field.",
                ],
                raw={"card_id": cid, "before": before, "after": after},
            )

        return [
            Scenario(self.rule_id, "Owner updates an allowed field",
                     "Updating a permitted field (card_limit) must succeed.",
                     Expectation.ACCEPT, valid_limit_update, valid=True),
            Scenario(self.rule_id, "Mass-assignment of a protected field",
                     "Writing a server-managed field (balance) must be refused.",
                     Expectation.REJECT, invalid_balance_write, valid=False),
        ]


ALL_RULES = [
    BR001_AccountOwnership,
    BR002_SufficientBalance,
    BR003_TransferLimit,
    BR004_Idempotency,
    BR005_AuthBeforeExecution,
    BR006_InstrumentOwnership,
    BR007_ValueAndState,
    BR008_ObjectPropertyLevel,
]
