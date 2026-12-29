import React from "react";

export default function SummaryCards({ summary }) {
  const s = summary || {};
  const cards = [
    { k: "Rules evaluated", v: s.total_rules ?? 0, cls: "" },
    { k: "Violated", v: s.violated ?? 0, cls: "violated" },
    { k: "Enforced", v: s.enforced ?? 0, cls: "enforced" },
    { k: "Inconclusive", v: s.inconclusive ?? 0, cls: "" },
  ];
  return (
    <div className="cards">
      {cards.map((c) => (
        <div className={`card ${c.cls}`} key={c.k}>
          <div className="k">{c.k}</div>
          <div className="v">{c.v}</div>
        </div>
      ))}
    </div>
  );
}
