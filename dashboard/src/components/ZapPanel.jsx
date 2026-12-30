import React, { useEffect, useMemo, useState } from "react";
import {
  BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, Cell, ResponsiveContainer,
} from "recharts";

// Layer 4 panel: OWASP ZAP technical scan results.
// Loads a zap_findings.json produced by run_zap.py. By default it is served
// statically by Vite from dashboard/public/zap_findings.json, so the student
// only has to drop a fresh scan there to update it. A different URL can be set
// with VITE_ZAP_URL.
const ZAP_URL =
  import.meta.env.VITE_ZAP_URL ||
  `${import.meta.env.BASE_URL || "/"}zap_findings.json`;

const AXIS = { fill: "#94a3b8", fontSize: 12 };
const tooltipStyle = {
  background: "#1f2838", border: "1px solid #2a3448", borderRadius: 8, color: "#e7ecf5",
};

// ZAP risk -> display label, rank (for sorting) and colour.
const SEV = {
  HIGH: { label: "High", rank: 0, color: "#e5484d" },
  MEDIUM: { label: "Medium", rank: 1, color: "#e5894d" },
  LOW: { label: "Low", rank: 2, color: "#e5c64d" },
  INFO: { label: "Informational", rank: 3, color: "#8aa0b6" },
};
const sevOf = (s) => SEV[(s || "").toUpperCase()] || { label: s || "?", rank: 9, color: "#8aa0b6" };

export default function ZapPanel() {
  const [data, setData] = useState(null);
  const [state, setState] = useState("loading"); // loading | ready | empty

  useEffect(() => {
    let alive = true;
    fetch(ZAP_URL, { cache: "no-store" })
      .then((r) => (r.ok ? r.json() : Promise.reject()))
      .then((j) => {
        if (!alive) return;
        if (j && Array.isArray(j.alerts)) { setData(j); setState("ready"); }
        else setState("empty");
      })
      .catch(() => alive && setState("empty"));
    return () => { alive = false; };
  }, []);

  // Severity bar data (always show High, even when zero).
  const sevData = useMemo(() => {
    if (!data) return [];
    const by = data.by_severity || {};
    const counts = { HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0, ...normaliseSeverity(by) };
    return ["HIGH", "MEDIUM", "LOW", "INFO"].map((k) => ({
      name: SEV[k].label, value: counts[k] || 0, color: SEV[k].color,
    }));
  }, [data]);

  // Distinct alert types with instance counts.
  const types = useMemo(() => {
    if (!data) return [];
    const m = new Map();
    for (const a of data.alerts) {
      const key = a.name;
      const row = m.get(key) || { name: key, severity: a.severity, cwe: a.cwe_id, count: 0 };
      row.count += 1;
      m.set(key, row);
    }
    return [...m.values()].sort(
      (x, y) => sevOf(x.severity).rank - sevOf(y.severity).rank || y.count - x.count
    );
  }, [data]);

  if (state === "loading") return null;

  if (state === "empty") {
    return (
      <div className="panel" style={{ marginTop: 18 }}>
        <h3>OWASP ZAP (Layer 4) — technical scan</h3>
        <p className="hint">
          No ZAP findings loaded. Run a scan with <code>python run_zap.py --url http://127.0.0.1:5000
          --zap http://127.0.0.1:8080 --api-key KEY --json zap_findings.json</code> and copy the
          resulting <code>zap_findings.json</code> into <code>dashboard/public/</code>.
        </p>
      </div>
    );
  }

  const total = data.total_alerts != null ? data.total_alerts : data.alerts.length;
  const hasHigh = (sevData.find((d) => d.name === "High") || {}).value > 0;

  return (
    <div style={{ marginTop: 18 }}>
      <h3 style={{ margin: "4px 0 2px" }}>OWASP ZAP (Layer 4) — technical scan</h3>
      <p className="hint" style={{ marginTop: 0 }}>
        Signature-based coverage that complements the business-rule findings. {total} alert
        instances across {types.length} distinct types on {data.target || "the target"}
        {hasHigh ? "" : " · no High-risk alerts"} · unauthenticated scan.
      </p>
      <div className="grid">
        <div className="panel">
          <h3>ZAP alerts by severity</h3>
          <p className="hint">Alert instances reported by OWASP ZAP.</p>
          <ResponsiveContainer width="100%" height={240}>
            <BarChart data={sevData} margin={{ left: 0, right: 10 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="#2a3448" />
              <XAxis dataKey="name" tick={AXIS} stroke="#2a3448" />
              <YAxis allowDecimals={false} tick={AXIS} stroke="#2a3448" />
              <Tooltip contentStyle={tooltipStyle} cursor={{ fill: "rgba(79,140,255,.08)" }} />
              <Bar dataKey="value" name="Alerts" radius={[4, 4, 0, 0]}>
                {sevData.map((d) => <Cell key={d.name} fill={d.color} />)}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
        <div className="panel">
          <h3>Alert types</h3>
          <p className="hint">All technical/configuration issues — no business-logic flaws.</p>
          <div style={{ maxHeight: 240, overflowY: "auto" }}>
            <table className="zap-table">
              <thead>
                <tr><th>Sev</th><th>Alert type</th><th>CWE</th><th style={{ textAlign: "right" }}>#</th></tr>
              </thead>
              <tbody>
                {types.map((t) => {
                  const s = sevOf(t.severity);
                  return (
                    <tr key={t.name}>
                      <td><span className="zap-sev" style={{ background: s.color }}>{s.label[0]}</span></td>
                      <td>{t.name}</td>
                      <td className="zap-cwe">{t.cwe ? `CWE-${t.cwe}` : "—"}</td>
                      <td style={{ textAlign: "right" }}>{t.count}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}

// by_severity may use INFO or INFORMATIONAL; normalise keys to HIGH/MEDIUM/LOW/INFO.
function normaliseSeverity(by) {
  const out = {};
  for (const [k, v] of Object.entries(by)) {
    const key = k.toUpperCase().startsWith("INFO") ? "INFO" : k.toUpperCase();
    out[key] = (out[key] || 0) + v;
  }
  return out;
}
