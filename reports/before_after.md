# Before / After: Secured vuln-bank Evaluation

- Generated: 2026-12-29T17:05:03
- Before: original vuln-bank (vulnerable) at http://127.0.0.1:5000
- After: secured/patched vuln-bank at http://127.0.0.1:5001
- **Result: 15 vulnerable before -> 0 vulnerable after; 15 flaws fixed.**

| ID | Flaw | Severity | Before | After | Outcome |
|---|---|---|---|---|---|
| T-AUTHZ-001 | Any account balance readable without authentication (BOLA) | HIGH | Vulnerable | Not vuln | Fixed |
| T-AUTHZ-002 | Freeze/unfreeze another customer's card (BOLA) | HIGH | Vulnerable | Not vuln | Fixed |
| T-BILL-001 | Negative bill payment credits the payer | CRITICAL | Vulnerable | Not vuln | Fixed |
| T-BILL-002 | Pay a bill using another customer's virtual card (BOLA) | HIGH | Vulnerable | Not vuln | Fixed |
| T-CARD-001 | Set virtual-card balance directly via mass assignment | CRITICAL | Vulnerable | Not vuln | Fixed |
| T-CARD-002 | Override the FX rate when funding a card (mass assignment) | CRITICAL | Vulnerable | Not vuln | Fixed |
| T-LOAN-001 | Same loan approved repeatedly inflates balance (workflow/race) | CRITICAL | Vulnerable | Not vuln | Fixed |
| T-LOAN-002 | Loan input validation (negative / zero amount) | INFO | Not vuln | Not vuln | Control (unchanged) |
| T-MERCH-001 | Negative charge amount credits the card | CRITICAL | Vulnerable | Not vuln | Fixed |
| T-MERCH-002 | Duplicate charge (no idempotency / replay protection) | MEDIUM | Vulnerable | Not vuln | Fixed |
| T-MERCH-003 | Insufficient-balance bypass: overspend a card via concurrent charges | HIGH | Vulnerable | Not vuln | Fixed |
| T-TRANSFER-001 | Negative transfer amount reverses the money flow | CRITICAL | Vulnerable | Not vuln | Fixed |
| T-TRANSFER-002 | Zero-value transfer accepted | INFO | Vulnerable | Not vuln | Fixed |
| T-TRANSFER-003 | Overdraft via concurrent transfers (TOCTOU race) | HIGH | Vulnerable | Not vuln | Fixed |
| T-TRANSFER-004 | Transfer to a non-existent account destroys funds | MEDIUM | Vulnerable | Not vuln | Fixed |
| T-TRANSFER-005 | Double-spend: an identical transfer can be replayed | MEDIUM | Vulnerable | Not vuln | Fixed |