"""Merchant payment (card charge) business logic test cases."""
from __future__ import annotations

import concurrent.futures

from ..core import refs
from ..core.finding import Severity, Status
from ..core.testcase import BaseTestCase, Context, register

CATEGORY = "Merchant payments"


def _make_funded_card(client, currency="USD", fund_usd=50.0):
    """Provision a user, create a card, optionally fund it. Returns (account, card_details)."""
    user = client.provision_account("card_owner")
    made = client.create_card(user.token, card_limit=1_000_000.0, currency=currency)
    if made.status_code != 200:
        raise RuntimeError(f"card create failed: {made.text[:150]}")
    card = made.json()["card_details"]
    if fund_usd:
        client.fund_card(user.token, card["id"], {"amount": fund_usd})
    return user, card


@register
class NegativeMerchantCharge(BaseTestCase):
    test_id = "T-MERCH-001"
    title = "Negative charge amount credits the card"
    category = CATEGORY
    severity = Severity.CRITICAL
    references = [refs.CWE_840, refs.CWE_20, refs.API6, refs.WSTG_BUSL_01]
    remediation = "Validate that charge amount is strictly positive (> 0) before processing."

    def run(self, ctx: Context):
        if not ctx.merchant_api_key:
            return self._finding(Status.SKIPPED, "No merchant credentials; merchant tests disabled.")
        c = ctx.client
        try:
            owner, card = _make_funded_card(c, "USD", fund_usd=0.0)
        except Exception as e:  # noqa: BLE001
            return self._finding(Status.ERROR, "Could not set up a card.", error=str(e))
        from .cards import _own_card_balance
        before = _own_card_balance(c, owner.token, card["id"])
        resp = c.charge_card(
            ctx.merchant_api_key, card["card_number"], -1000.0,
            cvv=card["cvv"], expiry=card["expiry_date"], order_id="neg-1",
        )
        after = _own_card_balance(c, owner.token, card["id"])
        ev = [
            f"Card {card['card_number']} balance before={before}.",
            f"Merchant charge amount=-1000 -> HTTP {resp.status_code}: {resp.text[:150]}",
            f"Card balance after={after}.",
        ]
        raw = {"card_id": card["id"], "before": before, "after": after, "http": resp.status_code}
        if after is not None and before is not None and after > before:
            return self._finding(
                Status.VULNERABLE,
                "A merchant charge with a negative amount is accepted and *increases* the card "
                "balance instead of taking payment — a merchant can mint balance onto any card.",
                ev, raw,
            )
        return self._finding(Status.NOT_VULNERABLE, "Negative charge was rejected.", ev, raw)


@register
class NoChargeIdempotency(BaseTestCase):
    test_id = "T-MERCH-002"
    title = "Duplicate charge (no idempotency / replay protection)"
    category = CATEGORY
    severity = Severity.MEDIUM
    references = [refs.CWE_799, refs.CWE_841, refs.API6, refs.WSTG_BUSL_03]
    remediation = (
        "Enforce idempotency on merchant_order_id (unique per merchant) and reject or de-dupe "
        "repeated charges with the same order id."
    )

    def run(self, ctx: Context):
        if not ctx.merchant_api_key:
            return self._finding(Status.SKIPPED, "No merchant credentials; merchant tests disabled.")
        c = ctx.client
        try:
            owner, card = _make_funded_card(c, "USD", fund_usd=50.0)
        except Exception as e:  # noqa: BLE001
            return self._finding(Status.ERROR, "Could not set up a funded card.", error=str(e))
        from .cards import _own_card_balance
        before = _own_card_balance(c, owner.token, card["id"])
        order_id = "dup-order-001"
        r1 = c.charge_card(ctx.merchant_api_key, card["card_number"], 10.0,
                           cvv=card["cvv"], expiry=card["expiry_date"], order_id=order_id)
        r2 = c.charge_card(ctx.merchant_api_key, card["card_number"], 10.0,
                           cvv=card["cvv"], expiry=card["expiry_date"], order_id=order_id)
        after = _own_card_balance(c, owner.token, card["id"])
        def ok(r):
            try:
                return r.status_code == 200 and (r.json() or {}).get("status") == "success"
            except Exception:  # noqa: BLE001
                return False
        both = ok(r1) and ok(r2)
        ev = [
            f"Two charges of 10 with the same merchant_order_id={order_id!r}.",
            f"Charge #1 HTTP {r1.status_code}; charge #2 HTTP {r2.status_code}.",
            f"Card balance {before} -> {after}.",
        ]
        raw = {"card_id": card["id"], "before": before, "after": after,
               "http": [r1.status_code, r2.status_code]}
        if both and after is not None and before is not None and (before - after) >= 20.0:
            return self._finding(
                Status.VULNERABLE,
                "The same order id can be charged repeatedly; both charges succeed and the card is "
                "debited twice. No idempotency key or replay protection on payments.", ev, raw,
            )
        return self._finding(Status.NOT_VULNERABLE, "Duplicate order id was de-duplicated or rejected.", ev, raw)


@register
class CardOverspendViaRace(BaseTestCase):
    test_id = "T-MERCH-003"
    title = "Insufficient-balance bypass: overspend a card via concurrent charges"
    category = CATEGORY
    severity = Severity.HIGH
    references = [refs.CWE_362, refs.CWE_367, refs.CWE_840, refs.A04, refs.WSTG_BUSL_03]
    remediation = (
        "Debit the card inside one atomic, row-locked transaction with a conditional "
        "UPDATE (current_balance >= amount), so simultaneous charges cannot both pass the check."
    )

    def run(self, ctx: Context):
        if not ctx.merchant_api_key:
            return self._finding(Status.SKIPPED, "No merchant credentials; merchant tests disabled.")
        c = ctx.client
        from .cards import _own_card_balance
        try:
            owner, card = _make_funded_card(c, "USD", fund_usd=20.0)
        except Exception as e:  # noqa: BLE001
            return self._finding(Status.ERROR, "Could not set up a funded card.", error=str(e))
        before = _own_card_balance(c, owner.token, card["id"])
        n = max(2, ctx.config.race_threads)
        amount = before or 20.0  # each charge tries to take the whole balance

        def fire(i):
            r = c.charge_card(
                ctx.merchant_api_key, card["card_number"], amount,
                cvv=card["cvv"], expiry=card["expiry_date"], order_id=f"race-{i}",
            )
            try:
                return (r.json() or {}).get("status")
            except Exception:  # noqa: BLE001
                return None

        with concurrent.futures.ThreadPoolExecutor(max_workers=n) as pool:
            statuses = list(pool.map(fire, range(n)))
        successes = sum(1 for s in statuses if s == "success")
        after = _own_card_balance(c, owner.token, card["id"])
        ev = [
            f"Funded card balance={before}; fired {n} concurrent charges of {amount}.",
            f"{successes} charges succeeded.",
            f"Card balance {before} -> {after}.",
        ]
        raw = {"card_id": card["id"], "before": before, "after": after, "successes": successes, "threads": n}
        if successes > 1 or (after is not None and after < 0):
            return self._finding(
                Status.VULNERABLE,
                "Concurrent charges each pass the balance check before any debit commits, so the "
                "card is spent past its balance (insufficient-balance bypass / card double-spend).",
                ev, raw,
            )
        return self._finding(Status.NOT_VULNERABLE, "Only one concurrent charge succeeded; card debit appears atomic.", ev, raw)
