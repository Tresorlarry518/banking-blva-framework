// Derive chart-ready data from an /assess (or /findings) result.
// Result shape: { target, state_oracle, started_at, summary:{...}, rules:[{...}] }

export const SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];

export const SEV_COLORS = {
  CRITICAL: "#e5484d",
  HIGH: "#f2711c",
  MEDIUM: "#e0b000",
  LOW: "#3aa0ff",
  INFO: "#7a8aa3",
};

export const VERDICT_COLORS = {
  VIOLATED: "#e5484d",
  ENFORCED: "#30a46c",
  INCONCLUSIVE: "#8b94a7",
};

const rulesOf = (result) => (result && Array.isArray(result.rules) ? result.rules : []);

// Severity distribution of the VIOLATED rules (the actual findings).
export function severityData(result) {
  const counts = {};
  rulesOf(result)
    .filter((r) => r.verdict === "VIOLATED")
    .forEach((r) => {
      const s = (r.severity || "INFO").toUpperCase();
      counts[s] = (counts[s] || 0) + 1;
    });
  return SEV_ORDER.filter((s) => counts[s]).map((s) => ({
    name: s,
    value: counts[s],
    color: SEV_COLORS[s],
  }));
}

// Verdict distribution (violated / enforced / inconclusive) for the current run.
export function verdictData(result) {
  const s = (result && result.summary) || {};
  const out = [];
  if (s.violated) out.push({ name: "VIOLATED", value: s.violated, color: VERDICT_COLORS.VIOLATED });
  if (s.enforced) out.push({ name: "ENFORCED", value: s.enforced, color: VERDICT_COLORS.ENFORCED });
  if (s.inconclusive) out.push({ name: "INCONCLUSIVE", value: s.inconclusive, color: VERDICT_COLORS.INCONCLUSIVE });
  return out;
}

// Findings (violated rules) grouped by business-logic category.
export function categoryData(result) {
  const counts = {};
  rulesOf(result)
    .filter((r) => r.verdict === "VIOLATED")
    .forEach((r) => {
      const c = r.category || "Other";
      counts[c] = (counts[c] || 0) + 1;
    });
  return Object.entries(counts)
    .map(([name, value]) => ({ name, value }))
    .sort((a, b) => b.value - a.value);
}

// Before/after comparison across two runs (e.g. vulnerable vs secured).
// before / after are result objects; either may be null.
// Short label for a run's target, e.g. "127.0.0.1:5000" from "http://127.0.0.1:5000".
function targetLabel(res) {
  const t = (res && res.target) || "";
  const stripped = t.replace(/^https?:\/\//, "").replace(/\/$/, "");
  return stripped || "This run";
}

export function beforeAfterData(before, after) {
  const row = (label, res) => ({
    name: label,
    Violated: res ? res.summary.violated : 0,
    Enforced: res ? res.summary.enforced : 0,
  });
  const out = [];
  if (before) out.push(row("Before", before));
  if (after) {
    // With two distinct runs the newest is the "After" column; with a single
    // run there is nothing to compare, so label the bar by its target instead
    // of implying it is an "after" result.
    out.push(row(before ? "After" : targetLabel(after), after));
  }
  return out;
}

export function fmtTarget(result) {
  if (!result) return "";
  const oracle = result.state_oracle === "db" ? "DB-state oracle" : "API-state oracle";
  return `${result.target} · ${oracle}`;
}
