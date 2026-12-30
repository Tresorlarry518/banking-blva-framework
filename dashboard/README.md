# BLVA Dashboard — Layer 1 (React)

A visual front-end for the Business Logic Vulnerability Assessment Framework. It reads the
FastAPI backend (Layer 2) and renders the vulnerability analytics: severity breakdown,
verdicts, findings by category, a before/after comparison, and an expandable rules table
with the per-scenario evidence. It can also launch an assessment (`POST /assess`) and
re-render live.

## What it shows

- **Summary cards** — rules evaluated, violated, enforced, inconclusive.
- **Findings by severity** (donut) — severity of the violated rules.
- **Verdicts** (donut) — violated vs enforced for the current run.
- **Findings by category** (bar) — Access control, Transaction integrity, Transaction policy, Workflow.
- **Before / after** (stacked bar) — run two targets (e.g. the vulnerable `:5000` and the secured
  `:5001` bank) and compare violated vs enforced, e.g. **7/7 → 0/7**.
- **Business rules table** — BR-001…BR-007 with red/green verdict badges; click a row to expand its
  accept/reject scenarios, the evidence lines, remediation and OWASP/CWE references.
- **Download PDF** — after a run, a button exports the assessment as a formatted PDF report
  (served by the API's `GET /report.pdf`).

## Prerequisites

- **Node.js 18+** (includes `npm`). Download: https://nodejs.org
- The **FastAPI backend running**. From the `bltf` project root:
  ```
  python run_api.py
  ```
  It serves on `http://127.0.0.1:8000` by default.
- At least one **target bank running** (the vulnerable vuln-bank on `:5000`, and optionally the
  secured copy on `:5001`).

## Run it (Windows / macOS / Linux)

```bash
cd dashboard
npm install
copy .env.example .env      # Windows   (macOS/Linux:  cp .env.example .env)
npm run dev
```

Vite prints a local URL (default http://localhost:5173) and opens it in your browser.

## Configure the API URL

The dashboard reads the backend location from `.env`:

```
VITE_API_BASE=http://127.0.0.1:8000
```

Change it only if you started the API on a different host/port. The backend already enables CORS,
so the browser can call it directly.

## Using it

1. Confirm the **API dot** (top right) is green.
2. Pick a preset (**Vulnerable :5000** / **Secured :5001**) or type a target URL.
3. (Optional) paste a **Database URL** to use the ground-truth Postgres oracle — this makes the
   concurrency/overdraft check (BR-002) deterministic. Without it, the API-state oracle is used.
4. Click **Run assessment**. The charts and table render from the response.
5. Run the secured target too to populate the **Before / after** comparison.

## Capturing the Chapter 4 figures

Good screenshots for the report:

- The full dashboard after assessing the **vulnerable** bank (summary 7 violated, the donuts and
  category bar populated).
- The **rules table** with one row expanded to its evidence (e.g. BR-003 transfer-limit, or BR-002
  overdraft).
- The **Before / after** chart after running both the vulnerable and secured banks (7/7 → 0/7).

## Project layout

```
dashboard/
  index.html
  package.json
  vite.config.js
  .env.example
  src/
    main.jsx
    App.jsx            # run bar, layout, before/after state
    api.js             # fetch client for the FastAPI backend
    selectors.js       # derive chart data from an /assess result
    theme.css
    components/
      SummaryCards.jsx
      Charts.jsx       # severity / verdict donuts, category + before-after bars (Recharts)
      RulesTable.jsx   # verdict badges + expandable scenarios & evidence
      ZapPanel.jsx     # OWASP ZAP (Layer 4): severity bar + alert-type table
  public/
    zap_findings.json  # ZAP scan loaded by ZapPanel (replace to refresh)
```

## OWASP ZAP panel (Layer 4)

The dashboard shows an **OWASP ZAP (Layer 4)** section with the technical scan results
beside the business-rule charts: a bar chart of alerts by severity and a table of the
distinct alert types (with CWE and instance counts). It reads `public/zap_findings.json`,
so it works with no backend and no CORS.

To refresh it with a new scan, run the launcher and copy the output into `public/`:

```bash
python run_zap.py --url http://127.0.0.1:5000 --zap http://127.0.0.1:8080 --api-key KEY --json zap_findings.json
copy zap_findings.json dashboard\public\zap_findings.json   # Windows (use cp on macOS/Linux)
```

Then reload the dashboard. A different location can be set with `VITE_ZAP_URL`.

## Troubleshooting

- **API dot is red / "Could not reach the API"** — the backend isn't running or `VITE_API_BASE`
  is wrong. Start `python run_api.py` and check the URL.
- **"Preflight GET … failed" or an empty result** — the *target bank* isn't up. Start vuln-bank
  on `:5000` (and the secured copy on `:5001`) first.
- **BR-002 shows enforced on the vulnerable bank occasionally** — the overdraft race is timing
  sensitive through the API oracle; supply the Database URL for the deterministic result.
