"""Virtual-card value manipulation test cases (mass assignment, FX tampering)."""
from __future__ import annotations

from ..core import refs
from ..core.finding import Severity, Status
from ..core.testcase import BaseTestCase, Context, register

CATEGORY = "Virtual cards"


def _own_card_balance(client, token, card_id):
    resp = client.list_cards(token)
    if resp.status_code != 200:
        return None
    for card in (resp.json() or {}).get("cards", []):
        if card["id"] == card_id:
            return float(card["balance"])
    return None


@register
class CardBalanceMassAssignment(BaseTestCase):
    test_id = "T-CARD-001"
    title = "Set virtual-card balance directly via mass assignment"
    category = CATEGORY
    severity = Severity.CRITICAL
    references = [refs.CWE_915, refs.API3, refs.A04]
    remediation = (
        "Whitelist the fields a client may update (e.g. only card_limit). Never build the "
        "UPDATE from arbitrary request keys; derive balance from funded transactions only."
    )

    def run(self, ctx: Context):
        c = ctx.client
        made = c.create_card(ctx.attacker.token, card_limit=1000.0)
        if made.status_code != 200:
            return self._finding(Status.ERROR, "Could not create card.", error=made.text[:200])
        card_id = made.json()["card_details"]["id"]
        before = _own_card_balance(c, ctx.attacker.token, card_id)
        injected = 999999.0
        # The update-limit endpoint turns every posted key into a SET clause.
        resp = c.update_card(ctx.attacker.token, card_id, {"current_balance": injected, "card_limit": injected})
        after = _own_card_balance(c, ctx.attacker.token, card_id)
        ev = [
            f"Card id={card_id}, balance before={before}.",
            f"POST update-limit with body {{'current_balance': {injected}, 'card_limit': {injected}}} -> HTTP {resp.status_code}.",
            f"Card balance after={after}.",
        ]
        raw = {"card_id": card_id, "before": before, "after": after, "http": resp.status_code}
        if after is not None and before is not None and after >= injected:
            return self._finding(
                Status.VULNERABLE,
                "The card-update endpoint writes any field the client sends, so a customer can "
                "set current_balance (and card_limit) to an arbitrary value without funding it "
                "from their account — money created from nothing.", ev, raw,
            )
        return self._finding(Status.NOT_VULNERABLE, "Balance field was not writable via the update endpoint.", ev, raw)


@register
class FundingExchangeRateTampering(BaseTestCase):
    test_id = "T-CARD-002"
    title = "Override the FX rate when funding a card (mass assignment)"
    category = CATEGORY
    severity = Severity.CRITICAL
    references = [refs.CWE_915, refs.CWE_840, refs.API3, refs.A04]
    remediation = (
        "Treat the exchange rate as server-only data keyed off the card currency. Ignore any "
        "client-supplied exchange_rate; whitelist request fields to {amount}."
    )

    def run(self, ctx: Context):
        c = ctx.client
        # Use a non-USD card so an exchange rate is applied.
        made = c.create_card(ctx.attacker.token, card_limit=10_000_000.0, currency="EUR")
        if made.status_code != 200:
            return self._finding(Status.ERROR, "Could not create card.", error=made.text[:200])
        card_id = made.json()["card_details"]["id"]
        main_before = c.balance_of(ctx.attacker.account_number, ctx.attacker.token)
        card_before = _own_card_balance(c, ctx.attacker.token, card_id)
        inflated_rate = 100000.0
        resp = c.fund_card(ctx.attacker.token, card_id, {"amount": 1, "exchange_rate": inflated_rate})
        main_after = c.balance_of(ctx.attacker.account_number, ctx.attacker.token)
        card_after = _own_card_balance(c, ctx.attacker.token, card_id)
        ev = [
            f"Funded card id={card_id} with amount=1 and injected exchange_rate={inflated_rate}.",
            f"HTTP {resp.status_code}: {resp.text[:160]}",
            f"Main balance {main_before} -> {main_after}; card balance {card_before} -> {card_after}.",
        ]
        raw = {"card_id": card_id, "main": [main_before, main_after], "card": [card_before, card_after], "http": resp.status_code}
        gained = (card_after or 0) - (card_before or 0)
        spent = (main_before or 0) - (main_after or 0)
        if gained > spent * 10:  # vastly more card value than main-balance spent
            return self._finding(
                Status.VULNERABLE,
                "The client can supply its own exchange_rate during funding. Spending $1 of main "
                f"balance credited the card ~{gained:.0f} units — value conjured by overriding an "
                "internal field that should never be client-controlled.", ev, raw,
            )
        return self._finding(Status.NOT_VULNERABLE, "Client exchange_rate was ignored during funding.", ev, raw)
