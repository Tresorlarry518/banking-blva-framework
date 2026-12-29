"""Thin HTTP client for the vuln-bank API.

One ``BankClient`` instance represents one identity (an anonymous caller, a
customer with a bearer token, or a merchant). The client only knows how to speak
the API; it holds no opinion about whether a response is a vulnerability — that
lives in the test cases.
"""
from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple

import requests


@dataclass
class Account:
    username: str
    password: str
    account_number: str
    token: str
    user_id: Optional[int] = None
    is_admin: bool = False


class BankClient:
    def __init__(self, base_url: str, timeout: float = 15.0):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.session = requests.Session()
        # Local testing: never route loopback traffic through an HTTP proxy that
        # may be configured in the environment.
        self.session.trust_env = False

    # -- low level ---------------------------------------------------------
    def _url(self, path: str) -> str:
        return f"{self.base_url}{path}"

    def request(
        self,
        method: str,
        path: str,
        token: Optional[str] = None,
        json: Optional[dict] = None,
        **kwargs: Any,
    ) -> requests.Response:
        headers = dict(kwargs.pop("headers", {}))
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return self.session.request(
            method,
            self._url(path),
            json=json,
            headers=headers,
            timeout=self.timeout,
            **kwargs,
        )

    # -- auth / customers --------------------------------------------------
    def register(self, username: str, password: str) -> requests.Response:
        return self.request("POST", "/register", json={"username": username, "password": password})

    def login(self, username: str, password: str) -> requests.Response:
        return self.request("POST", "/login", json={"username": username, "password": password})

    def provision_account(self, prefix: str = "bltf") -> Account:
        """Create a fresh customer and return a usable Account (token + acct no)."""
        username = f"{prefix}_{secrets.token_hex(4)}"
        password = "Test!" + secrets.token_hex(4)
        reg = self.register(username, password)
        if reg.status_code != 200:
            raise RuntimeError(f"register failed ({reg.status_code}): {reg.text[:200]}")
        return self.login_account(username, password)

    def login_account(self, username: str, password: str) -> Account:
        resp = self.login(username, password)
        if resp.status_code != 200:
            raise RuntimeError(f"login failed ({resp.status_code}): {resp.text[:200]}")
        data = resp.json()
        debug = data.get("debug_info", {}) or {}
        return Account(
            username=username,
            password=password,
            account_number=data.get("accountNumber") or debug.get("account_number", ""),
            token=data["token"],
            user_id=debug.get("user_id"),
            is_admin=bool(data.get("isAdmin")),
        )

    # -- transactions ------------------------------------------------------
    def check_balance(self, account_number: str, token: Optional[str] = None) -> requests.Response:
        return self.request("GET", f"/check_balance/{account_number}", token=token)

    def balance_of(self, account_number: str, token: Optional[str] = None) -> Optional[float]:
        resp = self.check_balance(account_number, token=token)
        if resp.status_code == 200:
            body = resp.json()
            if body.get("status") == "success":
                return float(body["balance"])
        return None

    def transfer(self, token: str, to_account: str, amount: float, description: str = "") -> requests.Response:
        payload = {"amount": amount, "to_account": to_account}
        if description:
            payload["description"] = description
        return self.request("POST", "/transfer", token=token, json=payload)

    def request_loan(self, token: str, amount: float) -> requests.Response:
        return self.request("POST", "/request_loan", token=token, json={"amount": amount})

    def approve_loan(self, token: str, loan_id: int) -> requests.Response:
        return self.request("POST", f"/admin/approve_loan/{loan_id}", token=token)

    # -- virtual cards -----------------------------------------------------
    def create_card(self, token: str, card_limit: float = 1000.0, currency: str = "USD") -> requests.Response:
        return self.request(
            "POST", "/api/virtual-cards/create", token=token,
            json={"card_limit": card_limit, "currency": currency},
        )

    def list_cards(self, token: str) -> requests.Response:
        return self.request("GET", "/api/virtual-cards", token=token)

    def update_card(self, token: str, card_id: int, fields: Dict[str, Any]) -> requests.Response:
        return self.request("POST", f"/api/virtual-cards/{card_id}/update-limit", token=token, json=fields)

    def toggle_freeze(self, token: str, card_id: int) -> requests.Response:
        return self.request("POST", f"/api/virtual-cards/{card_id}/toggle-freeze", token=token)

    def fund_card(self, token: str, card_id: int, payload: Dict[str, Any]) -> requests.Response:
        return self.request("POST", f"/api/virtual-cards/{card_id}/fund", token=token, json=payload)

    # -- bill payments -----------------------------------------------------
    def bill_categories(self) -> requests.Response:
        return self.request("GET", "/api/bill-categories")

    def billers_by_category(self, category_id: int) -> requests.Response:
        return self.request("GET", f"/api/billers/by-category/{category_id}")

    def first_biller_id(self) -> Optional[int]:
        """Return the id of any seeded biller, or None."""
        cats = self.bill_categories()
        if cats.status_code != 200:
            return None
        for cat in (cats.json() or {}).get("categories", []):
            resp = self.billers_by_category(cat["id"])
            if resp.status_code == 200:
                billers = (resp.json() or {}).get("billers", [])
                if billers:
                    return billers[0]["id"]
        return None

    def pay_bill(
        self, token: str, biller_id: int, amount: float,
        payment_method: str = "balance", card_id: Optional[int] = None,
    ) -> requests.Response:
        payload: Dict[str, Any] = {
            "biller_id": biller_id,
            "amount": amount,
            "payment_method": payment_method,
        }
        if card_id is not None:
            payload["card_id"] = card_id
        return self.request("POST", "/api/bill-payments/create", token=token, json=payload)

    # -- merchant ----------------------------------------------------------
    def register_merchant(self, name: str, email: str, password: str) -> requests.Response:
        return self.request(
            "POST", "/api/v1/merchants/register",
            json={"name": name, "email": email, "password": password},
        )

    def provision_merchant(self, prefix: str = "bltf_shop") -> str:
        """Register a merchant and return its plaintext API key."""
        name = f"{prefix}_{secrets.token_hex(3)}"
        email = f"{name}@example.test"
        password = "Shop!" + secrets.token_hex(4)
        resp = self.register_merchant(name, email, password)
        if resp.status_code not in (200, 201):
            raise RuntimeError(f"merchant register failed ({resp.status_code}): {resp.text[:200]}")
        data = resp.json()
        api_key = data.get("api_key") or (data.get("merchant") or {}).get("api_key")
        if not api_key:
            raise RuntimeError(f"no api_key in merchant register response: {resp.text[:200]}")
        return api_key

    def charge_card(
        self, api_key: str, card_number: str, amount: float,
        cvv: str = "", expiry: str = "", currency: str = "USD",
        order_id: Optional[str] = None,
    ) -> requests.Response:
        payload: Dict[str, Any] = {
            "card_number": card_number,
            "amount": amount,
            "currency": currency,
        }
        if cvv:
            payload["cvv"] = cvv
        if expiry:
            payload["expiry_date"] = expiry
        if order_id:
            payload["merchant_order_id"] = order_id
        return self.request(
            "POST", "/api/v1/payments/charge", json=payload,
            headers={"X-Merchant-Api-Key": api_key},
        )
