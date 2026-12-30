import React, { useState } from "react";

function Scenario({ sc }) {
  const pass = sc.passed;
  return (
    <div className={`scenario ${pass ? "pass" : "fail"}`}>
      <div className="st">
        <b>{sc.scenario_name}</b>
        <span className={`pill ${sc.expectation}`}>expect {sc.expectation}</span>
        <span className={`pill ${pass ? "ok" : "bad"}`}>{pass ? "enforced" : "violated"}</span>
      </div>
      <ul className="evidence">
        {(sc.evidence || []).map((e, i) => (
          <li key={i}>› {e}</li>
        ))}
        {sc.error ? <li>⚠ {sc.error}</li> : null}
      </ul>
    </div>
  );
}

function RuleRow({ rule }) {
  const [open, setOpen] = useState(false);
  const sev = (rule.severity || "INFO").toUpperCase();
  return (
    <>
      <div className="row" onClick={() => setOpen((o) => !o)}>
        <div><code>{rule.rule_id}</code></div>
        <div className="name">{rule.name}</div>
        <div className="cat">{rule.category}</div>
        <div><span className={`sev ${sev}`}>{sev}</span></div>
        <div>
          <span className={`verdict ${rule.verdict}`}>{rule.verdict}</span>
          {rule.trials > 1 && (
            <div className="trials">
              {rule.verdict === "ENFORCED"
                ? `enforced in ${rule.trials_enforced}/${rule.trials} trials`
                : `violated in ${rule.trials_violated}/${rule.trials} trials`}
            </div>
          )}
        </div>
        <div className={`chev ${open ? "open" : ""}`}>›</div>
      </div>
      {open && (
        <div className="detail">
          <div className="desc">{rule.description}</div>
          {(rule.scenarios || []).map((sc, i) => <Scenario key={i} sc={sc} />)}
          {rule.remediation && (
            <div className="desc" style={{ marginTop: 12 }}>
              <b style={{ color: "#e7ecf5" }}>Remediation:</b> {rule.remediation}
            </div>
          )}
          {!!(rule.references || []).length && (
            <div className="refs">
              {rule.references.map((ref, i) => (
                <a key={i} href={ref.url} target="_blank" rel="noreferrer" title={ref.title}>
                  {ref.label}
                </a>
              ))}
            </div>
          )}
          {!!(rule.mapped_test_cases || []).length && (
            <div className="desc" style={{ marginTop: 10, fontSize: 12 }}>
              Mapped test cases: {rule.mapped_test_cases.join(", ")}
            </div>
          )}
        </div>
      )}
    </>
  );
}

export default function RulesTable({ rules }) {
  if (!rules || !rules.length) return null;
  return (
    <div className="rules">
      <div className="row-head">
        <div>Rule</div>
        <div>Name</div>
        <div>Category</div>
        <div>Severity</div>
        <div>Verdict</div>
        <div></div>
      </div>
      {rules.map((r) => <RuleRow key={r.rule_id} rule={r} />)}
    </div>
  );
}
