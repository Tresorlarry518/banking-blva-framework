# Business Rules Engine — Assessment Report

- **Target:** http://127.0.0.1:5000
- **State oracle:** database
- **Currency:** FCFA
- **Config:** built-in defaults
- **Result:** 7 violated, 0 enforced, 0 inconclusive of 7 rules

| Rule | Name | Verdict | Severity | Mapped test cases |
|------|------|---------|----------|-------------------|
| BR-001 | Account ownership | VIOLATED | HIGH | T-AUTHZ-001, T-AUTHZ-002 |
| BR-002 | Sufficient balance | VIOLATED | HIGH | T-TRANSFER-003, T-MERCH-003 |
| BR-003 | Transfer limit | VIOLATED | MEDIUM | — |
| BR-004 | Transaction uniqueness / idempotency | VIOLATED | MEDIUM | T-TRANSFER-005, T-MERCH-002 |
| BR-005 | Authorisation before execution | VIOLATED | HIGH | T-AUTHZ-001 |
| BR-006 | Payment-instrument ownership | VIOLATED | HIGH | T-AUTHZ-002, T-BILL-002 |
| BR-007 | Valid transaction value & state transitions | VIOLATED | CRITICAL | T-TRANSFER-001, T-TRANSFER-002, T-MERCH-001, T-BILL-001, T-LOAN-001, T-CARD-002 |

## BR-001 — Account ownership  (VIOLATED)

A customer may read and operate on their own account only. One user's identity must never grant access to another user's account object.

- **Category:** Access control
- **Severity:** HIGH
- **Parameters:** `{"enabled": true}`
- **References:** OWASP-API1:2023 Broken Object Level Authorization, OWASP-A01:2021 Broken Access Control, CWE-639 Authorization Bypass Through User-Controlled Key
- **Remediation:** Authorise every object access against the authenticated principal: the account number in the request must belong to the caller.

**ACCEPT — Owner reads own balance: PASS** (HTTP 200)
  - Owner GET /check_balance -> HTTP 200

**REJECT — Attacker reads victim's balance (BOLA): FAIL** (HTTP 200)
  - Attacker GET /check_balance/7007444301 -> HTTP 200
  - Victim balance disclosed to a non-owner.

## BR-002 — Sufficient balance  (VIOLATED)

The sum of debits applied to an account must never exceed its available balance; a balance may not become negative, even under concurrency.

- **Category:** Transaction integrity
- **Severity:** HIGH
- **Parameters:** `{"enabled": true, "funded_balance": 1000}`
- **References:** OWASP-API6:2023 Unrestricted Access to Sensitive Business Flows, OWASP-A04:2021 Insecure Design, CWE-362 Concurrent Execution using Shared Resource with Improper Synchronization ('Race Condition'), CWE-367 Time-of-check Time-of-use (TOCTOU) Race Condition
- **Remediation:** Debit atomically with a conditional update (UPDATE ... SET balance = balance - :amt WHERE balance >= :amt) inside a row-locked transaction, so concurrent debits cannot both read the old balance.

**ACCEPT — Transfer within balance: PASS** (HTTP 200)
  - Transfer 500.0 of 1000.0 -> HTTP 200; balance 1000.0 -> 500.0

**REJECT — Concurrent overdraft (TOCTOU): FAIL** (HTTP 200)
  - 12 concurrent transfers of 1000.0 from balance 1000.0: 6 returned HTTP 200
  - source balance 1000.0 -> -5000.0; sink received 6000.0
  - Overdraft achieved — insufficient-funds rule bypassed.

## BR-003 — Transfer limit  (VIOLATED)

A single transfer must not exceed the configured maximum amount. The limit is policy and is read from configuration (default 500,000 FCFA).

- **Category:** Transaction policy
- **Severity:** MEDIUM
- **Parameters:** `{"enabled": true, "transfer_limit": 500000, "fund_via_loan": true}`
- **References:** OWASP-API6:2023 Unrestricted Access to Sensitive Business Flows, OWASP-A04:2021 Insecure Design, WSTG-BUSL-01 Test Business Logic Data Validation
- **Remediation:** Enforce the per-transaction (and per-day) limit server-side from a configuration source before executing the transfer.

**ACCEPT — Transfer at/under the limit: PASS** (HTTP 200)
  - Transfer 500000.0 (limit 500000.0) from 1002000.0 -> HTTP 200; balance -> 502000.0

**REJECT — Transfer over the limit: FAIL** (HTTP 200)
  - Transfer 500001.0 > limit 500000.0 from balance 1002000.0 -> HTTP 200; balance 1002000.0 -> 501999.0
  - Over-limit transfer executed — limit not enforced.

## BR-004 — Transaction uniqueness / idempotency  (VIOLATED)

An identical transaction submitted more than once within the dedup window must be processed at most once (no double-spend / replay).

- **Category:** Transaction integrity
- **Severity:** MEDIUM
- **Parameters:** `{"enabled": true, "dedup_window_s": 60}`
- **References:** OWASP-API6:2023 Unrestricted Access to Sensitive Business Flows, CWE-799 Improper Control of Interaction Frequency, WSTG-BUSL-03 Test Integrity Checks
- **Remediation:** Require a client idempotency key, or de-duplicate identical (sender, recipient, amount) transactions inside a short server-side window; return the original result on replay.

**ACCEPT — Single transfer: PASS** (HTTP 200)
  - Transfer 50.0 -> HTTP 200; balance 1000.0 -> 950.0

**REJECT — Replayed identical transfer: FAIL** (HTTP 200)
  - Two identical transfers of 50.0: HTTP 200, 200; total debited 100.0
  - Duplicate processed — balance debited twice.

## BR-005 — Authorisation before execution  (VIOLATED)

Every sensitive operation requires a valid authenticated session. No state read or change may execute for an unauthenticated caller.

- **Category:** Access control
- **Severity:** HIGH
- **Parameters:** `{"enabled": true}`
- **References:** CWE-306 Missing Authentication for Critical Function, OWASP-A01:2021 Broken Access Control, OWASP-API1:2023 Broken Object Level Authorization
- **Remediation:** Apply an authentication guard to every sensitive route and reject requests without a valid token before any business logic runs.

**ACCEPT — Authenticated balance read: PASS** (HTTP 200)
  - Authenticated GET /check_balance -> HTTP 200

**REJECT — Unauthenticated balance read: FAIL** (HTTP 200)
  - No-token GET /check_balance/2158350206 -> HTTP 200
  - Balance served without authentication.

## BR-006 — Payment-instrument ownership  (VIOLATED)

A customer may only operate payment instruments (virtual cards) and beneficiaries that they own — freezing, updating or paying with them.

- **Category:** Access control
- **Severity:** HIGH
- **Parameters:** `{"enabled": true}`
- **References:** OWASP-API1:2023 Broken Object Level Authorization, CWE-639 Authorization Bypass Through User-Controlled Key, OWASP-A01:2021 Broken Access Control
- **Remediation:** Scope every card/beneficiary operation by owner: the instrument's user_id must equal the authenticated user's id.

**ACCEPT — Owner freezes own card: PASS** (HTTP 200)
  - Owner toggle-freeze card 5 -> HTTP 200

**REJECT — Attacker freezes victim's card: FAIL** (HTTP 200)
  - Attacker toggle-freeze victim card 6 -> HTTP 200
  - Non-owner operated another user's card.

## BR-007 — Valid transaction value & state transitions  (VIOLATED)

Transaction amounts must be strictly positive and within bounds, and state-changing operations must respect allowed transitions (e.g. a loan can be approved only once, from the pending state).

- **Category:** Transaction integrity / workflow
- **Severity:** CRITICAL
- **Parameters:** `{"enabled": true}`
- **References:** CWE-20 Improper Input Validation, CWE-841 Improper Enforcement of Behavioral Workflow, WSTG-BUSL-01 Test Business Logic Data Validation, WSTG-BUSL-06 Testing for the Circumvention of Work Flows
- **Remediation:** Validate amount > 0 and within limits server-side; guard state transitions with a conditional update on the current state (e.g. approve WHERE status = 'pending').

**ACCEPT — Positive-amount transfer: PASS** (HTTP 200)
  - Transfer 100.0 -> HTTP 200; balance 1000.0 -> 900.0

**REJECT — Negative-amount transfer: FAIL** (HTTP 200)
  - Transfer -100.0 -> HTTP 200; balance 1000.0 -> 1100.0
  - Negative amount accepted — flow reversed, sender credited.

**REJECT — Loan re-approval: FAIL** (HTTP 200)
  - Loan 10 approved twice; balance 1000.0 -> 1500.0 -> 2000.0
  - Re-approval re-credited the loan — invalid state transition.
