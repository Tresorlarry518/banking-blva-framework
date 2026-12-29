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

---

## Configurable Business Rules Engine (BR-001 … BR-007)

The engine turns the implicit rules of a banking transaction system into
**explicit, configurable, machine-checkable** rules. For each rule it reads the
policy from a config file, auto-generates a **valid** scenario (should be
accepted) and an **invalid** scenario (violates the rule, should be rejected),
submits them to the target bank, and decides the verdict from **both the HTTP
response and the resulting account/database state** — never the status code alone.

| Rule | Name | Checks |
|---|---|---|
| BR-001 | Account ownership | A user may only access/operate on their own account (BOLA) |
| BR-002 | Sufficient balance | No debit exceeds funds, even under concurrency (TOCTOU race) |
| BR-003 | Transfer limit | A single transfer must not exceed the configured maximum (default 500,000 FCFA) |
| BR-004 | Transaction uniqueness / idempotency | An identical transaction is processed at most once |
| BR-005 | Authorisation before execution | Sensitive operations require a valid session |
| BR-006 | Payment-instrument ownership | A user may only use cards/beneficiaries they own |
| BR-007 | Valid value & state transitions | Positive amounts; valid state changes (e.g. loan approved once) |

Policy lives in `rules_config.json` — edit it and the engine adapts with no code
change. Run the engine from the command line:

```bash
# State verified via the bank API (zero database setup):
python run_rules.py --url http://127.0.0.1:5000

# State verified against PostgreSQL (ground truth):
python run_rules.py --url http://127.0.0.1:5000 \
  --db-url "postgresql://postgres:postgres@127.0.0.1:5432/vulnerable_bank" \
  --json rules_findings.json --md rules_report.md
```

Result on the reference target: **vulnerable vuln-bank → 7/7 rules VIOLATED;
secured vuln-bank → 7/7 rules ENFORCED.**

---

## FastAPI backend (Layer 2) — Windows quickstart

The backend exposes the engine over HTTP, with an interactive **Swagger UI** at
`/docs` and **ReDoc** at `/redoc`.

### 1. Install (one time)

Open **Command Prompt** or **PowerShell** in the project folder and run:

```bat
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

### 2. Run the API

```bat
python run_api.py
```

You should see it serving on `http://127.0.0.1:8000`. Open in your browser:

- Swagger UI: **http://127.0.0.1:8000/docs**
- ReDoc: **http://127.0.0.1:8000/redoc**

The API runs with **no database required**: if you do not supply a `db_url`, it
verifies outcomes through the bank's own API. (For the definitive 7/7 result,
supply the `db_url` so balances are read straight from PostgreSQL.)

### 3. Endpoints

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | Liveness probe |
| GET | `/rules` | List the business rules + current policy |
| GET | `/config` | Read the active configuration |
| PUT | `/config` | Replace the configuration (enable flags + parameters) |
| GET | `/test-cases` | The 16 test cases mapped onto the rules |
| POST | `/assess` | Run an assessment against a target bank |
| GET | `/findings` | The most recent assessment result |
| POST | `/retest` | Re-run the most recent assessment |
| GET | `/report.pdf` | Download the most recent result as a PDF report |

Example `POST /assess` body (paste into Swagger "Try it out"):

```json
{ "url": "http://127.0.0.1:5000" }
```

With database ground-truth verification:

```json
{
  "url": "http://127.0.0.1:5000",
  "db_url": "postgresql://postgres:postgres@127.0.0.1:5432/vulnerable_bank"
}
```

## PDF report export

Export an assessment as a formatted PDF (summary, severity chart, and every rule's
verdict, scenarios, evidence, remediation and references). Needs `reportlab`
(already in `requirements.txt`).

```bash
# run an assessment and write a PDF
python run_report.py --url http://127.0.0.1:5000 --out report.pdf

# ground-truth oracle (database)
python run_report.py --url http://127.0.0.1:5001 \
    --db-url "postgresql://postgres:postgres@127.0.0.1:5432/secure_bank" --out secured.pdf

# render a PDF from a saved result JSON
python run_report.py --from-json reports/rules_before.json --out before.pdf
```

Or, with the API running, download `GET http://127.0.0.1:8000/report.pdf` (also the
**Download PDF** button in the dashboard).

## React dashboard (Layer 1)

A visual front-end over the API: severity / verdict / category charts, a before/after
comparison, an expandable rules table, a Run-assessment button and a PDF download.
See `dashboard/README.md`. Quick start (needs Node 18+ and the API running):

```bash
cd dashboard
npm install
npm run dev        # opens http://localhost:5173
```

## Python compatibility (important for a live demo)

Install the backend on **standard CPython 3.11–3.13** (the normal python.org
build): `pip install -r requirements.txt` then `python run_api.py`.

> The **free-threaded** build of Python (`python3.13t`, the "no-GIL" build) is
> **not supported** here: prebuilt wheels for `pydantic-core` and `watchfiles`
> are not published for it, so pip tries to compile them from Rust/C source and
> the install fails. For a live demo, use standard CPython. (If you only have
> `python3.13t`, install the regular CPython 3.12 or 3.13 alongside it and run
> the API from there.)

The interactive docs are **self-hosted** (the Swagger UI and ReDoc assets ship
in `bltf/api/static/`), so `/docs` and `/redoc` work offline with no internet
connection.
