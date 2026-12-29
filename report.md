# Business Logic Vulnerability Assessment — vuln-bank

- **Target:** `http://127.0.0.1:5000`
- **Generated:** 2026-12-29T17:34:46
- **Scope:** local, deliberately vulnerable instance only (authorised testing)

## Summary

| Metric | Count |
|---|---|
| Test cases run | 16 |
| **Vulnerable** | **15** |
| &nbsp;&nbsp;Critical | 6 |
| &nbsp;&nbsp;High | 5 |
| &nbsp;&nbsp;Medium | 3 |
| &nbsp;&nbsp;Info | 1 |
| Not vulnerable | 1 |
| Errors / skipped | 0 / 0 |

| ID | Title | Severity | Status |
|---|---|---|---|
| T-AUTHZ-001 | Any account balance readable without authentication (BOLA) | HIGH | VULNERABLE |
| T-AUTHZ-002 | Freeze/unfreeze another customer's card (BOLA) | HIGH | VULNERABLE |
| T-BILL-001 | Negative bill payment credits the payer | CRITICAL | VULNERABLE |
| T-BILL-002 | Pay a bill using another customer's virtual card (BOLA) | HIGH | VULNERABLE |
| T-CARD-001 | Set virtual-card balance directly via mass assignment | CRITICAL | VULNERABLE |
| T-CARD-002 | Override the FX rate when funding a card (mass assignment) | CRITICAL | VULNERABLE |
| T-LOAN-001 | Same loan approved repeatedly inflates balance (workflow/race) | CRITICAL | VULNERABLE |
| T-LOAN-002 | Loan input validation (negative / zero amount) | INFO | NOT_VULNERABLE |
| T-MERCH-001 | Negative charge amount credits the card | CRITICAL | VULNERABLE |
| T-MERCH-002 | Duplicate charge (no idempotency / replay protection) | MEDIUM | VULNERABLE |
| T-MERCH-003 | Insufficient-balance bypass: overspend a card via concurrent charges | HIGH | VULNERABLE |
| T-TRANSFER-001 | Negative transfer amount reverses the money flow | CRITICAL | VULNERABLE |
| T-TRANSFER-002 | Zero-value transfer accepted | INFO | VULNERABLE |
| T-TRANSFER-003 | Overdraft via concurrent transfers (TOCTOU race) | HIGH | VULNERABLE |
| T-TRANSFER-004 | Transfer to a non-existent account destroys funds | MEDIUM | VULNERABLE |
| T-TRANSFER-005 | Double-spend: an identical transfer can be replayed | MEDIUM | VULNERABLE |

## Findings

### T-BILL-001 — Negative bill payment credits the payer

- **Status:** VULNERABLE
- **Severity:** CRITICAL
- **Category:** Bill payments
- **References:** [CWE-840](https://cwe.mitre.org/data/definitions/840.html), [CWE-20](https://cwe.mitre.org/data/definitions/20.html), [OWASP-API6:2023](https://owasp.org/API-Security/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows/), [WSTG-BUSL-01](https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/10-Business_Logic_Testing/01-Test_Business_Logic_Data_Validation)

**What was tested / found.** A negative bill payment is accepted and *increases* the payer's balance (balance - (negative) = credit) — free money via the bill rail.

**Evidence**

```
Paid biller id=1 amount=-750 from balance -> HTTP 200: {
  "message": "Payment processed successfully", 
  "payment_details": {
    "amount": -750.0, 
    "card_id": null, 
    "payment_method": "balance",
Payer balance 1000.0 -> 1750.0.
```

**Remediation.** Validate the payment amount is strictly positive and within the biller's min/max.

### T-CARD-001 — Set virtual-card balance directly via mass assignment

- **Status:** VULNERABLE
- **Severity:** CRITICAL
- **Category:** Virtual cards
- **References:** [CWE-915](https://cwe.mitre.org/data/definitions/915.html), [OWASP-API3:2023](https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/), [OWASP-A04:2021](https://owasp.org/Top10/A04_2021-Insecure_Design/)

**What was tested / found.** The card-update endpoint writes any field the client sends, so a customer can set current_balance (and card_limit) to an arbitrary value without funding it from their account — money created from nothing.

**Evidence**

```
Card id=3, balance before=0.0.
POST update-limit with body {'current_balance': 999999.0, 'card_limit': 999999.0} -> HTTP 200.
Card balance after=999999.0.
```

**Remediation.** Whitelist the fields a client may update (e.g. only card_limit). Never build the UPDATE from arbitrary request keys; derive balance from funded transactions only.

### T-CARD-002 — Override the FX rate when funding a card (mass assignment)

- **Status:** VULNERABLE
- **Severity:** CRITICAL
- **Category:** Virtual cards
- **References:** [CWE-915](https://cwe.mitre.org/data/definitions/915.html), [CWE-840](https://cwe.mitre.org/data/definitions/840.html), [OWASP-API3:2023](https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/), [OWASP-A04:2021](https://owasp.org/Top10/A04_2021-Insecure_Design/)

**What was tested / found.** The client can supply its own exchange_rate during funding. Spending $1 of main balance credited the card ~100000 units — value conjured by overriding an internal field that should never be client-controlled.

**Evidence**

```
Funded card id=4 with amount=1 and injected exchange_rate=100000.0.
HTTP 200: {
  "funding": {
    "card_balance_after": 100000.0, 
    "card_currency": "EUR", 
    "card_id": 4, 
    "card_type": "standard", 
    "converted_amount": 1000
Main balance 1000.0 -> 999.0; card balance 0.0 -> 100000.0.
```

**Remediation.** Treat the exchange rate as server-only data keyed off the card currency. Ignore any client-supplied exchange_rate; whitelist request fields to {amount}.

### T-LOAN-001 — Same loan approved repeatedly inflates balance (workflow/race)

- **Status:** VULNERABLE
- **Severity:** CRITICAL
- **Category:** Loans
- **References:** [CWE-841](https://cwe.mitre.org/data/definitions/841.html), [CWE-362](https://cwe.mitre.org/data/definitions/362.html), [OWASP-A04:2021](https://owasp.org/Top10/A04_2021-Insecure_Design/), [WSTG-BUSL-06](https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/10-Business_Logic_Testing/06-Testing_for_the_Circumvention_of_Work_Flows)

**What was tested / found.** Approving one loan more than once credits the balance each time. Approval does not check whether the loan is already approved, and the status flip + credit are not atomic, so a single loan can be cashed out many times over.

**Evidence**

```
Borrower requested a 500.0 loan (id=1).
Fired 20 concurrent approvals; 20 reported success.
Borrower balance 1000.0 -> 11000.0 (credited 10000.0).
```

**Remediation.** Make approval idempotent: only credit when the loan is still 'pending', and flip the status and credit the balance in one atomic, row-locked transaction.

### T-MERCH-001 — Negative charge amount credits the card

- **Status:** VULNERABLE
- **Severity:** CRITICAL
- **Category:** Merchant payments
- **References:** [CWE-840](https://cwe.mitre.org/data/definitions/840.html), [CWE-20](https://cwe.mitre.org/data/definitions/20.html), [OWASP-API6:2023](https://owasp.org/API-Security/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows/), [WSTG-BUSL-01](https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/10-Business_Logic_Testing/01-Test_Business_Logic_Data_Validation)

**What was tested / found.** A merchant charge with a negative amount is accepted and *increases* the card balance instead of taking payment — a merchant can mint balance onto any card.

**Evidence**

```
Card 3876636499438300 balance before=0.0.
Merchant charge amount=-1000 -> HTTP 200: {
  "card_details": {
    "account_number": "3742735609", 
    "balance_after": 1000.0, 
    "balance_before": 0.0, 
    "card_currency": "USD", 
    
Card balance after=1000.0.
```

**Remediation.** Validate that charge amount is strictly positive (> 0) before processing.

### T-TRANSFER-001 — Negative transfer amount reverses the money flow

- **Status:** VULNERABLE
- **Severity:** CRITICAL
- **Category:** Transfers
- **References:** [CWE-840](https://cwe.mitre.org/data/definitions/840.html), [CWE-20](https://cwe.mitre.org/data/definitions/20.html), [OWASP-API6:2023](https://owasp.org/API-Security/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows/), [OWASP-A04:2021](https://owasp.org/Top10/A04_2021-Insecure_Design/), [WSTG-BUSL-01](https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/10-Business_Logic_Testing/01-Test_Business_Logic_Data_Validation)

**What was tested / found.** A negative transfer amount is accepted. The sender is *credited* and the recipient *debited*, so any customer can drain another account by sending a negative transfer to it.

**Evidence**

```
Attacker sent amount=-500.0 to victim 9929564004.
HTTP 200: {
  "message": "Transfer Completed", 
  "new_balance": 1499.0, 
  "status": "success"
}

Attacker balance 999.0 -> 1499.0; victim balance 1000.0 -> 500.0.
```

**Remediation.** Reject non-positive amounts server-side before any balance change (amount must be > 0). Validate against the raw value, never its absolute value.

### T-AUTHZ-001 — Any account balance readable without authentication (BOLA)

- **Status:** VULNERABLE
- **Severity:** HIGH
- **Category:** Authorization
- **References:** [CWE-639](https://cwe.mitre.org/data/definitions/639.html), [CWE-306](https://cwe.mitre.org/data/definitions/306.html), [OWASP-API1:2023](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/), [OWASP-A01:2021](https://owasp.org/Top10/A01_2021-Broken_Access_Control/)

**What was tested / found.** Anyone can read any customer's balance (and username) with no credentials by supplying the account number. No authentication or ownership check.

**Evidence**

```
Unauthenticated GET /check_balance/9929564004 -> HTTP 200
Response: {
  "account_number": "9929564004", 
  "balance": 1000.0, 
  "status": "success", 
  "username": "victim_01428b76"
}

```

**Remediation.** Require authentication on balance lookups and authorize that the caller owns (or may view) the requested account before returning data.

### T-AUTHZ-002 — Freeze/unfreeze another customer's card (BOLA)

- **Status:** VULNERABLE
- **Severity:** HIGH
- **Category:** Authorization
- **References:** [CWE-639](https://cwe.mitre.org/data/definitions/639.html), [OWASP-API1:2023](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/), [OWASP-A01:2021](https://owasp.org/Top10/A01_2021-Broken_Access_Control/), [WSTG-BUSL-06](https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/10-Business_Logic_Testing/06-Testing_for_the_Circumvention_of_Work_Flows)

**What was tested / found.** A customer can freeze or unfreeze a card belonging to a different customer just by guessing its (sequential) id. No ownership check on the card.

**Evidence**

```
Victim card id=1.
Attacker POST /api/virtual-cards/1/toggle-freeze -> HTTP 200: {
  "message": "Card frozen successfully", 
  "status": "success"
}

```

**Remediation.** Scope every card operation to the authenticated owner (WHERE id=? AND user_id=?).

### T-BILL-002 — Pay a bill using another customer's virtual card (BOLA)

- **Status:** VULNERABLE
- **Severity:** HIGH
- **Category:** Bill payments
- **References:** [CWE-639](https://cwe.mitre.org/data/definitions/639.html), [OWASP-API1:2023](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/), [OWASP-A01:2021](https://owasp.org/Top10/A01_2021-Broken_Access_Control/), [WSTG-BUSL-06](https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/10-Business_Logic_Testing/06-Testing_for_the_Circumvention_of_Work_Flows)

**What was tested / found.** A customer can pay their own bills by charging a *different* customer's virtual card: the card id is not checked against the payer, so the victim's card is debited (spending funds that are not the payer's).

**Evidence**

```
Victim card id=2, balance before=200.0.
Attacker paid biller id=1 amount=150 using card_id=2 -> HTTP 200: {
  "message": "Payment processed successfully", 
  "payment_details": {
    "amount": 150.0, 
    "card_id": 2, 
    "payment_method": "virtual_card"
Victim card balance after=50.0.
```

**Remediation.** Verify the card belongs to the authenticated payer (WHERE id=? AND user_id=?) before charging it.

### T-MERCH-003 — Insufficient-balance bypass: overspend a card via concurrent charges

- **Status:** VULNERABLE
- **Severity:** HIGH
- **Category:** Merchant payments
- **References:** [CWE-362](https://cwe.mitre.org/data/definitions/362.html), [CWE-367](https://cwe.mitre.org/data/definitions/367.html), [CWE-840](https://cwe.mitre.org/data/definitions/840.html), [OWASP-A04:2021](https://owasp.org/Top10/A04_2021-Insecure_Design/), [WSTG-BUSL-03](https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/10-Business_Logic_Testing/03-Test_Integrity_Checks)

**What was tested / found.** Concurrent charges each pass the balance check before any debit commits, so the card is spent past its balance (insufficient-balance bypass / card double-spend).

**Evidence**

```
Funded card balance=20.0; fired 20 concurrent charges of 20.0.
2 charges succeeded.
Card balance 20.0 -> -20.0.
```

**Remediation.** Debit the card inside one atomic, row-locked transaction with a conditional UPDATE (current_balance >= amount), so simultaneous charges cannot both pass the check.

### T-TRANSFER-003 — Overdraft via concurrent transfers (TOCTOU race)

- **Status:** VULNERABLE
- **Severity:** HIGH
- **Category:** Transfers
- **References:** [CWE-362](https://cwe.mitre.org/data/definitions/362.html), [CWE-367](https://cwe.mitre.org/data/definitions/367.html), [OWASP-A04:2021](https://owasp.org/Top10/A04_2021-Insecure_Design/), [WSTG-BUSL-03](https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/10-Business_Logic_Testing/03-Test_Integrity_Checks)

**What was tested / found.** Concurrent transfers bypass the balance check: more value leaves the account than it ever held, driving it into overdraft. Classic time-of-check/time-of-use race with no atomic debit.

**Evidence**

```
Fired 20 concurrent transfers of 1000.0 from a balance of 1000.0.
2 transfers reported success.
Source balance 1000.0 -> -1000.0; sink received 3000.0.
```

**Remediation.** Perform the balance check and debit atomically in one transaction with row locking (SELECT ... FOR UPDATE) or a conditional UPDATE guarded by balance >= amount, so concurrent requests cannot both pass the check.

### T-MERCH-002 — Duplicate charge (no idempotency / replay protection)

- **Status:** VULNERABLE
- **Severity:** MEDIUM
- **Category:** Merchant payments
- **References:** [CWE-799](https://cwe.mitre.org/data/definitions/799.html), [CWE-841](https://cwe.mitre.org/data/definitions/841.html), [OWASP-API6:2023](https://owasp.org/API-Security/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows/), [WSTG-BUSL-03](https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/10-Business_Logic_Testing/03-Test_Integrity_Checks)

**What was tested / found.** The same order id can be charged repeatedly; both charges succeed and the card is debited twice. No idempotency key or replay protection on payments.

**Evidence**

```
Two charges of 10 with the same merchant_order_id='dup-order-001'.
Charge #1 HTTP 200; charge #2 HTTP 200.
Card balance 50.0 -> 30.0.
```

**Remediation.** Enforce idempotency on merchant_order_id (unique per merchant) and reject or de-dupe repeated charges with the same order id.

### T-TRANSFER-004 — Transfer to a non-existent account destroys funds

- **Status:** VULNERABLE
- **Severity:** MEDIUM
- **Category:** Transfers
- **References:** [CWE-840](https://cwe.mitre.org/data/definitions/840.html), [CWE-20](https://cwe.mitre.org/data/definitions/20.html), [WSTG-BUSL-01](https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/10-Business_Logic_Testing/01-Test_Business_Logic_Data_Validation)

**What was tested / found.** The sender is debited even though no recipient account exists, so the money simply vanishes from the ledger (debit without a matching credit).

**Evidence**

```
Transfer of 100 to non-existent account '0000000000-does-not-exist' -> HTTP 200: {
  "message": "Transfer Completed", 
  "new_balance": 900.0, 
  "status": "success"
}

Sender balance 1000.0 -> 900.0.
```

**Remediation.** Verify the destination account exists (and the credit actually applied) within the same transaction; roll back the debit otherwise.

### T-TRANSFER-005 — Double-spend: an identical transfer can be replayed

- **Status:** VULNERABLE
- **Severity:** MEDIUM
- **Category:** Transfers
- **References:** [CWE-799](https://cwe.mitre.org/data/definitions/799.html), [CWE-841](https://cwe.mitre.org/data/definitions/841.html), [OWASP-API6:2023](https://owasp.org/API-Security/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows/), [WSTG-BUSL-03](https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/10-Business_Logic_Testing/03-Test_Integrity_Checks)

**What was tested / found.** There is no idempotency or replay protection on transfers: resubmitting the identical transaction processes it again and debits the sender a second time (a double transaction / double-spend).

**Evidence**

```
Submitted the same transfer of 100.0 twice (same recipient and description).
Submission #1 HTTP 200; #2 HTTP 200.
Sender balance 1000.0 -> 800.0 (debited 200.0).
```

**Remediation.** Give each transfer a client-supplied idempotency key (or derive one) and reject a second submission with the same key within a window; record and de-duplicate replays.

### T-TRANSFER-002 — Zero-value transfer accepted

- **Status:** VULNERABLE
- **Severity:** INFO
- **Category:** Transfers
- **References:** [CWE-20](https://cwe.mitre.org/data/definitions/20.html), [WSTG-BUSL-01](https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/10-Business_Logic_Testing/01-Test_Business_Logic_Data_Validation)

**What was tested / found.** Zero-value transfers are accepted, allowing meaningless/no-op transactions and junk ledger entries.

**Evidence**

```
Transfer of amount=0 -> HTTP 200: {
  "message": "Transfer Completed", 
  "new_balance": 1499.0, 
  "status": "success"
}

```

**Remediation.** Reject zero-value transfers; they are never a legitimate operation.

### T-LOAN-002 — Loan input validation (negative / zero amount)

- **Status:** NOT_VULNERABLE
- **Severity:** INFO
- **Category:** Loans
- **References:** [CWE-20](https://cwe.mitre.org/data/definitions/20.html), [WSTG-BUSL-01](https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/10-Business_Logic_Testing/01-Test_Business_Logic_Data_Validation)

**What was tested / found.** Negative and zero loan amounts are correctly rejected by server-side validation.

**Evidence**

```
request_loan(-1000) -> HTTP 400: {
  "message": "Loan amount must be greater than zero", 
  "status": "error"
}

request_loan(0) -> HTTP 400: {
  "message": "Loan amount must be greater than zero", 
  "status": "error"
}

```

**Remediation.** Keep rejecting non-positive loan amounts server-side.

---
_Generated by bltf, a business logic vulnerability assessment framework, against a local vuln-bank instance._