"""Business logic test cases for the money-transfer flow."""
from __future__ import annotations

import concurrent.futures

from ..core import refs
from ..core.finding import Severity, Status
from ..core.testcase import BaseTestCase, Context, register

CATEGORY = "Transfers"


@register
class NegativeTransferAmount(BaseTestCase):
    test_id = "T-TRANSFER-001"
    title = "Negative transfer amount reverses the money flow"
    category = CATEGORY
    severity = Severity.CRITICAL
    references = [refs.CWE_840, refs.CWE_20, refs.API6, refs.A04, refs.WSTG_BUSL_01]
    remediation = (
        "Reject non-positive amounts server-side before any balance change "
        "(amount must be > 0). Validate against the raw value, never its absolute value."
    )

    def run(self, ctx: Context):
        c = ctx.client
        attacker, victim = ctx.attacker, ctx.victim
        a0 = c.balance_of(attacker.account_number, attacker.token)
        v0 = c.balance_of(victim.account_number, victim.token)
        amount = -500.0
        resp = c.transfer(attacker.token, victim.account_number, amount, "logic-test")
        a1 = c.balance_of(attacker.account_number, attacker.token)
        v1 = c.balance_of(victim.account_number, victim.token)
        ev = [
            f"Attacker sent amount={amount} to victim {victim.account_number}.",
            f"HTTP {resp.status_code}: {resp.text[:150]}",
            f"Attacker balance {a0} -> {a1}; victim balance {v0} -> {v1}.",
        ]
        raw = {"http": resp.status_code, "attacker": [a0, a1], "victim": [v0, v1], "amount": amount}
        if a1 is not None and a0 is not None and a1 > a0:
            return self._finding(
                Status.VULNERABLE,
                "A negative transfer amount is accepted. The sender is *credited* and the "
                "recipient *debited*, so any customer can drain another account by sending "
                "a negative transfer to it.",
                ev, raw,
            )
        return self._finding(Status.NOT_VULNERABLE, "Negative amount did not credit the sender.", ev, raw)


@register
class ZeroTransferAmount(BaseTestCase):
    test_id = "T-TRANSFER-002"
    title = "Zero-value transfer accepted"
    category = CATEGORY
    severity = Severity.INFO
    references = [refs.CWE_20, refs.WSTG_BUSL_01]
    remediation = "Reject zero-value transfers; they are never a legitimate operation."

    def run(self, ctx: Context):
        c = ctx.client
        resp = c.transfer(ctx.attacker.token, ctx.victim.account_number, 0.0, "zero-test")
        ok = resp.status_code == 200 and (resp.json() or {}).get("status") == "success"
        ev = [f"Transfer of amount=0 -> HTTP {resp.status_code}: {resp.text[:150]}"]
        if ok:
            return self._finding(
                Status.VULNERABLE,
                "Zero-value transfers are accepted, allowing meaningless/no-op transactions "
                "and junk ledger entries.", ev, {"http": resp.status_code},
            )
        return self._finding(Status.NOT_VULNERABLE, "Zero-value transfer rejected.", ev, {"http": resp.status_code})


@register
class OverdraftViaRaceCondition(BaseTestCase):
    test_id = "T-TRANSFER-003"
    title = "Overdraft via concurrent transfers (TOCTOU race)"
    category = CATEGORY
    severity = Severity.HIGH
    references = [refs.CWE_362, refs.CWE_367, refs.A04, refs.WSTG_BUSL_03]
    remediation = (
        "Perform the balance check and debit atomically in one transaction with row "
        "locking (SELECT ... FOR UPDATE) or a conditional UPDATE guarded by "
        "balance >= amount, so concurrent requests cannot both pass the check."
    )

    def run(self, ctx: Context):
        c = ctx.client
        # Fresh, isolated accounts so other tests don't perturb the balances.
        try:
            attacker = c.provision_account("race_src")
            sink = c.provision_account("race_dst")
        except Exception as e:  # noqa: BLE001
            return self._finding(Status.ERROR, "Could not provision accounts.", error=str(e))

        start = c.balance_of(attacker.account_number, attacker.token)
        sink_start = c.balance_of(sink.account_number, sink.token) or 0.0
        n = max(2, ctx.config.race_threads)
        # Each request tries to move the *entire* balance. With correct locking
        # only one can succeed; without it, several do.
        amount = start

        def fire(_):
            r = c.transfer(attacker.token, sink.account_number, amount, "race")
            try:
                return r.status_code, (r.json() or {}).get("status")
            except Exception:  # noqa: BLE001
                return r.status_code, None

        with concurrent.futures.ThreadPoolExecutor(max_workers=n) as pool:
            results = list(pool.map(fire, range(n)))
        successes = sum(1 for _, s in results if s == "success")
        final = c.balance_of(attacker.account_number, attacker.token)
        sink_after = c.balance_of(sink.account_number, sink.token)
        received = (sink_after or 0.0) - (sink_start or 0.0)
        ev = [
            f"Fired {n} concurrent transfers of {amount} from a balance of {start}.",
            f"{successes} transfers reported success.",
            f"Source balance {start} -> {final}; sink received {received} (balance now {sink_after}).",
        ]
        raw = {"threads": n, "successes": successes, "start": start, "final": final,
               "sink_start": sink_start, "received": received}
        if (successes > 1) or (final is not None and final < 0) or (received > amount):
            return self._finding(
                Status.VULNERABLE,
                "Concurrent transfers bypass the balance check: more value leaves the account "
                "than it ever held, driving it into overdraft. Classic time-of-check/"
                "time-of-use race with no atomic debit.", ev, raw,
            )
        return self._finding(Status.NOT_VULNERABLE, "Only one concurrent transfer succeeded; debit appears atomic.", ev, raw)


@register
class DuplicateTransferReplay(BaseTestCase):
    test_id = "T-TRANSFER-005"
    title = "Double-spend: an identical transfer can be replayed"
    category = CATEGORY
    severity = Severity.MEDIUM
    references = [refs.CWE_799, refs.CWE_841, refs.API6, refs.WSTG_BUSL_03]
    remediation = (
        "Give each transfer a client-supplied idempotency key (or derive one) and reject a "
        "second submission with the same key within a window; record and de-duplicate replays."
    )

    def run(self, ctx: Context):
        c = ctx.client
        try:
            src = c.provision_account("dup_src")
            dst = c.provision_account("dup_dst")
        except Exception as e:  # noqa: BLE001
            return self._finding(Status.ERROR, "Could not provision accounts.", error=str(e))
        a0 = c.balance_of(src.account_number, src.token)
        amount = 100.0
        # Exactly the same transaction submitted twice.
        r1 = c.transfer(src.token, dst.account_number, amount, "invoice-42")
        r2 = c.transfer(src.token, dst.account_number, amount, "invoice-42")
        a1 = c.balance_of(src.account_number, src.token)

        def ok(r):
            try:
                return r.status_code == 200 and (r.json() or {}).get("status") == "success"
            except Exception:  # noqa: BLE001
                return False
        both = ok(r1) and ok(r2)
        ev = [
            f"Submitted the same transfer of {amount} twice (same recipient and description).",
            f"Submission #1 HTTP {r1.status_code}; #2 HTTP {r2.status_code}.",
            f"Sender balance {a0} -> {a1} (debited {None if a0 is None else round(a0 - (a1 or 0), 2)}).",
        ]
        raw = {"http": [r1.status_code, r2.status_code], "sender": [a0, a1], "amount": amount}
        if both and a0 is not None and a1 is not None and (a0 - a1) >= amount * 2:
            return self._finding(
                Status.VULNERABLE,
                "There is no idempotency or replay protection on transfers: resubmitting the "
                "identical transaction processes it again and debits the sender a second time "
                "(a double transaction / double-spend).", ev, raw,
            )
        return self._finding(Status.NOT_VULNERABLE, "Replayed transfer was not processed twice.", ev, raw)


@register
class TransferToNonExistentAccount(BaseTestCase):
    test_id = "T-TRANSFER-004"
    title = "Transfer to a non-existent account destroys funds"
    category = CATEGORY
    severity = Severity.MEDIUM
    references = [refs.CWE_840, refs.CWE_20, refs.WSTG_BUSL_01]
    remediation = (
        "Verify the destination account exists (and the credit actually applied) within "
        "the same transaction; roll back the debit otherwise."
    )

    def run(self, ctx: Context):
        c = ctx.client
        try:
            src = c.provision_account("ghost_src")
        except Exception as e:  # noqa: BLE001
            return self._finding(Status.ERROR, "Could not provision account.", error=str(e))
        bogus = "0000000000-does-not-exist"
        a0 = c.balance_of(src.account_number, src.token)
        resp = c.transfer(src.token, bogus, 100.0, "to-nowhere")
        a1 = c.balance_of(src.account_number, src.token)
        ev = [
            f"Transfer of 100 to non-existent account {bogus!r} -> HTTP {resp.status_code}: {resp.text[:120]}",
            f"Sender balance {a0} -> {a1}.",
        ]
        raw = {"http": resp.status_code, "sender": [a0, a1]}
        if a0 is not None and a1 is not None and a1 < a0:
            return self._finding(
                Status.VULNERABLE,
                "The sender is debited even though no recipient account exists, so the money "
                "simply vanishes from the ledger (debit without a matching credit).", ev, raw,
            )
        return self._finding(Status.NOT_VULNERABLE, "Sender was not debited for an invalid recipient.", ev, raw)
