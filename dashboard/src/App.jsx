import React, { useEffect, useMemo, useState } from "react";
import { API_BASE, getHealth, getFindings, runAssess } from "./api.js";
import SummaryCards from "./components/SummaryCards.jsx";
import RulesTable from "./components/RulesTable.jsx";
import ZapPanel from "./components/ZapPanel.jsx";
import { SeverityDonut, VerdictDonut, CategoryBar, BeforeAfterBar } from "./components/Charts.jsx";
import { fmtTarget } from "./selectors.js";

const PRESETS = [
  { label: "Vulnerable :5000", url: "http://127.0.0.1:5000" },
  { label: "Secured :5001", url: "http://127.0.0.1:5001" },
];

export default function App() {
  const [url, setUrl] = useState("http://127.0.0.1:5000");
  const [dbUrl, setDbUrl] = useState("");
  const [trials, setTrials] = useState(1);
  const [allowExternal, setAllowExternal] = useState(false);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState(null);
  const [health, setHealth] = useState("unknown"); // up | down | unknown
  // History of runs, newest first, for the before/after comparison.
  const [history, setHistory] = useState([]);

  // On load: probe the API and pull the last stored assessment, if any.
  useEffect(() => {
    getHealth()
      .then(() => setHealth("up"))
      .catch(() => setHealth("down"));
    getFindings()
      .then((r) => {
        if (r && r.rules) {
          setResult(r);
          setHistory([r]);
          if (r.target) setUrl(r.target);
        }
      })
      .catch(() => { /* none yet */ });
  }, []);

  async function onRun() {
    setRunning(true);
    setError("");
    try {
      const body = { url: url.trim(), allow_external: allowExternal };
      if (dbUrl.trim()) body.db_url = dbUrl.trim();
      const t = Math.max(1, Math.min(50, Number(trials) || 1));
      if (t > 1) body.trials = t;
      const r = await runAssess(body);
      setResult(r);
      setHealth("up");
      // Keep newest first; dedupe by target so before/after compares distinct targets.
      setHistory((prev) => {
        const withoutSame = prev.filter((x) => x.target !== r.target);
        return [r, ...withoutSame].slice(0, 4);
      });
    } catch (e) {
      setError(e.message || String(e));
    } finally {
      setRunning(false);
    }
  }

  // before = older distinct target, after = newest run.
  const { before, after } = useMemo(() => {
    if (history.length >= 2) return { after: history[0], before: history[1] };
    if (history.length === 1) return { after: history[0], before: null };
    return { after: null, before: null };
  }, [history]);

  const rules = (result && result.rules) || [];

  return (
    <div className="app">
      <div className="header">
        <div>
          <h1>Business Logic Vulnerability Dashboard</h1>
          <div className="sub">
            Visual analytics for the BLVA framework — Layer 1 over the FastAPI backend.
          </div>
        </div>
        <div className="badge-api">
          <span className={`dot ${health}`} />
          API: {API_BASE}
        </div>
      </div>

      <div className="runbar">
        <div className="field">
          <label>Target URL</label>
          <input type="text" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="http://127.0.0.1:5000" />
          <div className="presets">
            {PRESETS.map((p) => (
              <button type="button" className="preset-btn" key={p.url} onClick={() => setUrl(p.url)}>
                {p.label}
              </button>
            ))}
          </div>
        </div>
        <div className="field">
          <label>Database URL (optional — ground-truth oracle)</label>
          <input
            type="text"
            value={dbUrl}
            onChange={(e) => setDbUrl(e.target.value)}
            placeholder="postgresql://postgres:postgres@127.0.0.1:5432/vulnerable_bank"
          />
        </div>
        <div className="field" style={{ maxWidth: 110 }}>
          <label>Trials / rule</label>
          <input
            type="number"
            min="1"
            max="50"
            value={trials}
            onChange={(e) => setTrials(e.target.value)}
            title="Repeat each rule N times with fresh accounts and new transactions"
          />
        </div>
        <div className="field check">
          <input id="ext" type="checkbox" checked={allowExternal} onChange={(e) => setAllowExternal(e.target.checked)} />
          <label htmlFor="ext" style={{ textTransform: "none", letterSpacing: 0 }}>allow non-local target</label>
        </div>
        <button className="run" onClick={onRun} disabled={running}>
          {running ? "Running…" : "Run assessment"}
        </button>
        {result && (
          <a className="run pdf" href={`${API_BASE}/report.pdf`} target="_blank" rel="noreferrer">
            Download PDF
          </a>
        )}
      </div>

      {error && <div className="error">⚠ {error}</div>}

      {!result && !error && (
        <div className="notice">
          No assessment yet. Make sure the API is running (<code>python run_api.py</code>) and a target bank is up,
          then click <b>Run assessment</b>.
        </div>
      )}

      {result && (
        <>
          <div className="meta">
            Target: {fmtTarget(result)}
            {result.started_at ? ` · ${new Date(result.started_at).toLocaleString()}` : ""}
            {result.trials > 1
              ? ` · ${result.trials} trials/rule · ${(result.summary && result.summary.rule_evaluations) || result.trials * rules.length} independent rule-evaluations`
              : ""}
          </div>

          <SummaryCards summary={result.summary} />

          <div className="grid">
            <div className="panel">
              <h3>Findings by severity</h3>
              <p className="hint">Severity of the violated business rules.</p>
              <SeverityDonut result={result} />
            </div>
            <div className="panel">
              <h3>Verdicts (this run)</h3>
              <p className="hint">Violated vs enforced across all rules.</p>
              <VerdictDonut result={result} />
            </div>
            <div className="panel">
              <h3>Findings by category</h3>
              <p className="hint">Business-logic area of each violation.</p>
              <CategoryBar result={result} />
            </div>
            <div className="panel">
              <h3>Before / after</h3>
              <p className="hint">
                {before
                  ? `${before.target} vs ${after.target}`
                  : "Run a second target (e.g. the secured bank) to compare."}
              </p>
              <BeforeAfterBar before={before} after={after} />
            </div>
          </div>

          <h3 style={{ margin: "4px 0 10px" }}>Business rules ({rules.length})</h3>
          <RulesTable rules={rules} />
        </>
      )}

      <ZapPanel />

      <div className="footer">
        BLVA Framework · Business Rules Engine (BR-001–BR-008) + OWASP ZAP (Layer 4) · generated by the FastAPI backend
      </div>
    </div>
  );
}
