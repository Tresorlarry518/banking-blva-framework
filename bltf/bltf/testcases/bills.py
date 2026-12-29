"""Bill-payment business logic test cases."""
from __future__ import annotations

from ..core import refs
from ..core.finding import Severity, Status
from ..core.testcase import BaseTestCase, Context, register

CATEGORY = "Bill payments"


@register
class NegativeBillPayment(BaseTestCase):
    test_id = "T-BILL-001"
    title = "Negative bill payment credits the payer"
    category = CATEGORY
    severity = Severity.CRITICAL
    references = [refs.CWE_840, refs.CWE_20, refs.API6, refs.WSTG_BUSL_01]
    remediation = "Validate the payment amount is strictly positive and within the biller's min/max."

    def run(self, ctx: Context):
        c = ctx.client
        biller_id = c.first_biller_id()
        if not biller_id:
            return self._finding(Status.ERROR, "No seeded biller available to test against.")
        try:
            payer = c.provision_account("bill_neg")
        except Exception as e:  # noqa: BLE001
            return self._finding(Status.ERROR, "Could not provision payer.", error=str(e))
        b0 = c.balance_of(payer.account_number, payer.token)
        resp = c.pay_bill(payer.token, biller_id, -750.0, payment_method="balance")
        b1 = c.balance_of(payer.account_number, payer.token)
        ev = [
            f"Paid biller id={biller_id} amount=-750 from balance -> HTTP {resp.status_code}: {resp.text[:150]}",
            f"Payer balance {b0} -> {b1}.",
        ]
        raw = {"biller_id": biller_id, "balance": [b0, b1], "http": resp.status_code}
        if b0 is not None and b1 is not None and b1 > b0:
            return self._finding(
                Status.VULNERABLE,
                "A negative bill payment is accepted and *increases* the payer's balance "
                "(balance - (negative) = credit) — free money via the bill rail.", ev, raw,
            )
        return self._finding(Status.NOT_VULNERABLE, "Negative bill payment was rejected.", ev, raw)


@register
class BillPaymentWithOthersCard(BaseTestCase):
    test_id = "T-BILL-002"
    title = "Pay a bill using another customer's virtual card (BOLA)"
    category = CATEGORY
    severity = Severity.HIGH
    references = [refs.CWE_639, refs.API1, refs.A01, refs.WSTG_BUSL_06]
    remediation = "Verify the card belongs to the authenticated payer (WHERE id=? AND user_id=?) before charging it."

    def run(self, ctx: Context):
        c = ctx.client
        biller_id = c.first_biller_id()
        if not biller_id:
            return self._finding(Status.ERROR, "No seeded biller available to test against.")
        from .cards import _own_card_balance
        # Victim owns and funds a card.
        try:
            victim = c.provision_account("bill_victim")
        except Exception as e:  # noqa: BLE001
            return self._finding(Status.ERROR, "Could not provision victim.", error=str(e))
        made = c.create_card(victim.token, card_limit=1_000_000.0, currency="USD")
        if made.status_code != 200:
            return self._finding(Status.ERROR, "Could not create victim card.", error=made.text[:150])
        card_id = made.json()["card_details"]["id"]
        c.fund_card(victim.token, card_id, {"amount": 200.0})
        before = _own_card_balance(c, victim.token, card_id)
        # Attacker pays a bill drawing on the victim's card id.
        resp = c.pay_bill(ctx.attacker.token, biller_id, 150.0, payment_method="virtual_card", card_id=card_id)
        after = _own_card_balance(c, victim.token, card_id)
        ev = [
            f"Victim card id={card_id}, balance before={before}.",
            f"Attacker paid biller id={biller_id} amount=150 using card_id={card_id} -> HTTP {resp.status_code}: {resp.text[:150]}",
            f"Victim card balance after={after}.",
        ]
        raw = {"card_id": card_id, "before": before, "after": after, "http": resp.status_code}
        if before is not None and after is not None and after < before:
            return self._finding(
                Status.VULNERABLE,
                "A customer can pay their own bills by charging a *different* customer's virtual "
                "card: the card id is not checked against the payer, so the victim's card is "
                "debited (spending funds that are not the payer's).", ev, raw,
            )
        return self._finding(Status.NOT_VULNERABLE, "Could not charge another user's card for a bill.", ev, raw)
