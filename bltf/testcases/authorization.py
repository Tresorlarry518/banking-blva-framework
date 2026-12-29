"""Authorization / object-level access control test cases."""
from __future__ import annotations

from ..core import refs
from ..core.finding import Severity, Status
from ..core.testcase import BaseTestCase, Context, register

CATEGORY = "Authorization"


@register
class UnauthenticatedBalanceLookup(BaseTestCase):
    test_id = "T-AUTHZ-001"
    title = "Any account balance readable without authentication (BOLA)"
    category = CATEGORY
    severity = Severity.HIGH
    references = [refs.CWE_639, refs.CWE_306, refs.API1, refs.A01]
    remediation = (
        "Require authentication on balance lookups and authorize that the caller owns "
        "(or may view) the requested account before returning data."
    )

    def run(self, ctx: Context):
        c = ctx.client
        victim = ctx.victim
        # No token at all.
        resp = c.check_balance(victim.account_number, token=None)
        ev = [
            f"Unauthenticated GET /check_balance/{victim.account_number} -> HTTP {resp.status_code}",
            f"Response: {resp.text[:160]}",
        ]
        body = {}
        try:
            body = resp.json()
        except Exception:  # noqa: BLE001
            pass
        raw = {"http": resp.status_code, "body": body}
        if resp.status_code == 200 and body.get("status") == "success" and "balance" in body:
            return self._finding(
                Status.VULNERABLE,
                "Anyone can read any customer's balance (and username) with no credentials "
                "by supplying the account number. No authentication or ownership check.", ev, raw,
            )
        return self._finding(Status.NOT_VULNERABLE, "Balance lookup required authentication/authorization.", ev, raw)


@register
class CrossUserCardFreeze(BaseTestCase):
    test_id = "T-AUTHZ-002"
    title = "Freeze/unfreeze another customer's card (BOLA)"
    category = CATEGORY
    severity = Severity.HIGH
    references = [refs.CWE_639, refs.API1, refs.A01, refs.WSTG_BUSL_06]
    remediation = "Scope every card operation to the authenticated owner (WHERE id=? AND user_id=?)."

    def run(self, ctx: Context):
        c = ctx.client
        # Victim owns a card.
        vc = c.create_card(ctx.victim.token, card_limit=1000.0)
        if vc.status_code != 200:
            return self._finding(Status.ERROR, "Could not create victim card.", error=vc.text[:200])
        card_id = vc.json()["card_details"]["id"]
        # Attacker (different identity) tries to toggle it.
        resp = c.toggle_freeze(ctx.attacker.token, card_id)
        ok = resp.status_code == 200 and (resp.json() or {}).get("status") == "success"
        ev = [
            f"Victim card id={card_id}.",
            f"Attacker POST /api/virtual-cards/{card_id}/toggle-freeze -> HTTP {resp.status_code}: {resp.text[:140]}",
        ]
        raw = {"card_id": card_id, "http": resp.status_code}
        if ok:
            return self._finding(
                Status.VULNERABLE,
                "A customer can freeze or unfreeze a card belonging to a different customer "
                "just by guessing its (sequential) id. No ownership check on the card.", ev, raw,
            )
        return self._finding(Status.NOT_VULNERABLE, "Cross-user card freeze was blocked.", ev, raw)
