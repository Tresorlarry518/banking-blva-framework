# bltf — Business Logic Vulnerability Assessment Framework

A reusable Python framework that runs **business logic** test cases against a
**local, deliberately vulnerable** online-banking application
([vuln-bank](https://github.com/Commando-X/vuln-bank)) and reports each finding
with its flaw, severity, concrete evidence, and a mapping to recognised
references (OWASP API Security Top 10 2023, OWASP Top 10 2021, OWASP WSTG
business logic tests, and MITRE CWE).

> **Authorised, local use only.** This is an offensive testing tool. It is built
> for a deliberately vulnerable app you run on your own machine. The target host
> is validated at startup and any non-loopback / non-private address is refused
> unless you explicitly pass `--allow-external` (which you should only do with
> written authorisation for that target).

## What it tests

| ID | Flaw | Severity | Maps to |
|---|---|---|---|
| T-TRANSFER-001 | Negative transfer amount reverses the money flow | Critical | CWE-840, CWE-20, API6:2023, A04:2021 |
| T-TRANSFER-002 | Zero-value transfer accepted | Info | CWE-20, WSTG-BUSL-01 |
| T-TRANSFER-003 | Overdraft via concurrent transfers (TOCTOU race) | High | CWE-362, CWE-367, A04:2021 |
| T-TRANSFER-004 | Transfer to a non-existent account destroys funds | Medium | CWE-840, CWE-20 |
| T-TRANSFER-005 | Double-spend: identical transfer can be replayed | Medium | CWE-799, CWE-841, API6:2023 |
| T-AUTHZ-001 | Any balance readable without authentication (BOLA) | High | CWE-639, CWE-306, API1:2023, A01:2021 |
| T-AUTHZ-002 | Freeze another customer's card (BOLA) | High | CWE-639, API1:2023, A01:2021 |
| T-CARD-001 | Set card balance directly via mass assignment | Critical | CWE-915, API3:2023 |
| T-CARD-002 | Override the FX rate when funding a card | Critical | CWE-915, CWE-840, API3:2023 |
| T-LOAN-001 | Same loan approved repeatedly inflates balance | Critical | CWE-841, CWE-362, A04:2021 |
| T-LOAN-002 | Loan input validation (negative / zero) | Info | CWE-20 (control check) |
| T-MERCH-001 | Negative merchant charge credits the card | Critical | CWE-840, CWE-20, API6:2023 |
| T-MERCH-002 | Duplicate charge, no idempotency / replay protection | Medium | CWE-799, CWE-841, API6:2023 |
| T-MERCH-003 | Overspend a card via concurrent charges (insufficient-balance bypass) | High | CWE-362, CWE-367, CWE-840, A04:2021 |
| T-BILL-001 | Negative bill payment credits the payer | Critical | CWE-840, CWE-20, API6:2023 |
| T-BILL-002 | Pay a bill using another customer's card (BOLA) | High | CWE-639, API1:2023, A01:2021 |

## 1. Stand up the target (vuln-bank)

**Option A — Docker (recommended by the vuln-bank authors):**

```bash
git clone https://github.com/Commando-X/vuln-bank
cd vuln-bank
cp .env.example .env
docker compose up -d --build
# app on http://127.0.0.1:5000  (default admin: admin / admin123)
```

**Option B — run it natively** (what to do if Docker can't build the image,
e.g. no network for the base image). Requires a local PostgreSQL:

```bash
# create the database (user/pass postgres/postgres, db vulnerable_bank)
python3 -m venv .venv && . .venv/bin/activate
pip install "psycopg2-binary>=2.9.10" flask werkzeug pyjwt flask-swagger-ui flask-cors python-dotenv requests graphene
DB_HOST=127.0.0.1 DB_USER=postgres DB_PASSWORD=postgres DB_NAME=vulnerable_bank python app.py
```

The app auto-creates its tables and a default `admin` account on first start.

## 2. Run the assessment

```bash
cd bltf
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt

python run_assessment.py                        # summary to the console
python run_assessment.py --md report.md --json findings.json
```

Useful flags:

```
--url URL            Target base URL (default http://127.0.0.1:5000)
--only T-ID [...]    Run only specific test cases
--no-admin           Skip tests that need an admin approver
--no-merchant        Skip merchant payment tests
--race-threads N     Concurrency for race-condition tests (default 20)
--allow-external     Permit a non-local target (authorised engagements only)
```

The process exits non-zero if any test is `VULNERABLE`, so it can gate CI.

## 3. How it is built (for extending it)

```
bltf/
  config.py              # Config + safety guard (local/private target only)
  client.py              # BankClient: HTTP wrapper + identity provisioning
  core/
    finding.py           # Finding / Severity / Status / Reference types
    refs.py              # canonical OWASP & CWE citations
    testcase.py          # BaseTestCase + @register registry + Context
    runner.py            # AssessmentRunner: preflight, setup, run
    reporter.py          # console / JSON / Markdown reporters
  testcases/
    transfers.py  authorization.py  cards.py  loans.py  merchant.py  bills.py
run_assessment.py        # CLI entry point
```

**Add a test case:** subclass `BaseTestCase` in a module under `testcases/`,
set the metadata (`test_id`, `title`, `category`, `severity`, `references`,
`remediation`), implement `run(ctx)` to return `self._finding(...)`, and decorate
the class with `@register`. The runner discovers it automatically.
