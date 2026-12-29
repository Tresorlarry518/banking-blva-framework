"""State oracles: read the *actual* account state, to verify financial impact.

The engine never trusts an HTTP status code alone. After every scenario it asks
a ``StateProbe`` what really happened to the money:

  - ``ApiStateProbe`` reads balances back through the bank's own API (black-box,
    zero dependencies beyond ``requests``). This is the default.
  - ``DbStateProbe`` reads the ``users.balance`` column straight from PostgreSQL
    (ground truth — the "resulting database state"). Enabled with ``--db-url``.

Both expose the same ``balance(account)`` call so rules are written once.
"""
from __future__ import annotations

from typing import Optional

from ..client import Account, BankClient


class StateProbe:
    kind = "base"

    def balance(self, account: Account) -> Optional[float]:  # pragma: no cover
        raise NotImplementedError

    def close(self) -> None:
        pass


class ApiStateProbe(StateProbe):
    """Reads balances through the authenticated banking API."""

    kind = "api"

    def __init__(self, client: BankClient):
        self.client = client

    def balance(self, account: Account) -> Optional[float]:
        # Use the account's own token so the read is legitimate even on a
        # secured target that (correctly) gates balance reads behind ownership.
        return self.client.balance_of(account.account_number, token=account.token)


class DbStateProbe(StateProbe):
    """Reads balances directly from PostgreSQL — authoritative ground truth."""

    kind = "db"

    def __init__(self, db_url: str):
        import psycopg2  # imported lazily: only needed when --db-url is given

        self._psycopg2 = psycopg2
        self._conn = psycopg2.connect(db_url)
        self._conn.autocommit = True

    def balance(self, account: Account) -> Optional[float]:
        with self._conn.cursor() as cur:
            cur.execute(
                "SELECT balance FROM users WHERE account_number = %s",
                (account.account_number,),
            )
            row = cur.fetchone()
            return float(row[0]) if row and row[0] is not None else None

    def close(self) -> None:
        try:
            self._conn.close()
        except Exception:  # noqa: BLE001
            pass
