import React from "react";
import {
  PieChart, Pie, Cell, ResponsiveContainer, Tooltip, Legend,
  BarChart, Bar, XAxis, YAxis, CartesianGrid,
} from "recharts";
import {
  severityData, verdictData, categoryData, beforeAfterData, SEV_COLORS,
} from "../selectors.js";

const AXIS = { fill: "#94a3b8", fontSize: 12 };
const tooltipStyle = {
  background: "#1f2838", border: "1px solid #2a3448", borderRadius: 8, color: "#e7ecf5",
};

function Empty({ msg }) {
  return <div className="notice">{msg}</div>;
}

export function SeverityDonut({ result }) {
  const data = severityData(result);
  if (!data.length) return <Empty msg="No violations to break down." />;
  return (
    <ResponsiveContainer width="100%" height={240}>
      <PieChart>
        <Pie data={data} dataKey="value" nameKey="name" innerRadius={55} outerRadius={85} paddingAngle={2}>
          {data.map((d) => <Cell key={d.name} fill={d.color} />)}
        </Pie>
        <Tooltip contentStyle={tooltipStyle} />
        <Legend wrapperStyle={{ fontSize: 12, color: "#94a3b8" }} />
      </PieChart>
    </ResponsiveContainer>
  );
}

export function VerdictDonut({ result }) {
  const data = verdictData(result);
  if (!data.length) return <Empty msg="Run an assessment to see verdicts." />;
  return (
    <ResponsiveContainer width="100%" height={240}>
      <PieChart>
        <Pie data={data} dataKey="value" nameKey="name" innerRadius={55} outerRadius={85} paddingAngle={2}>
          {data.map((d) => <Cell key={d.name} fill={d.color} />)}
        </Pie>
        <Tooltip contentStyle={tooltipStyle} />
        <Legend wrapperStyle={{ fontSize: 12, color: "#94a3b8" }} />
      </PieChart>
    </ResponsiveContainer>
  );
}

export function CategoryBar({ result }) {
  const data = categoryData(result);
  if (!data.length) return <Empty msg="No findings by category yet." />;
  return (
    <ResponsiveContainer width="100%" height={240}>
      <BarChart data={data} layout="vertical" margin={{ left: 10, right: 20 }}>
        <CartesianGrid strokeDasharray="3 3" stroke="#2a3448" horizontal={false} />
        <XAxis type="number" allowDecimals={false} tick={AXIS} stroke="#2a3448" />
        <YAxis type="category" dataKey="name" width={150} tick={AXIS} stroke="#2a3448" />
        <Tooltip contentStyle={tooltipStyle} cursor={{ fill: "rgba(79,140,255,.08)" }} />
        <Bar dataKey="value" name="Findings" fill="#4f8cff" radius={[0, 4, 4, 0]} />
      </BarChart>
    </ResponsiveContainer>
  );
}

export function BeforeAfterBar({ before, after }) {
  const data = beforeAfterData(before, after);
  if (!data.length) return <Empty msg="Run a target to populate." />;
  return (
    <ResponsiveContainer width="100%" height={240}>
      <BarChart data={data} margin={{ left: 0, right: 10 }}>
        <CartesianGrid strokeDasharray="3 3" stroke="#2a3448" />
        <XAxis dataKey="name" tick={AXIS} stroke="#2a3448" />
        <YAxis allowDecimals={false} tick={AXIS} stroke="#2a3448" />
        <Tooltip contentStyle={tooltipStyle} cursor={{ fill: "rgba(79,140,255,.08)" }} />
        <Legend wrapperStyle={{ fontSize: 12, color: "#94a3b8" }} />
        <Bar dataKey="Violated" stackId="a" fill="#e5484d" radius={[4, 4, 0, 0]} />
        <Bar dataKey="Enforced" stackId="a" fill="#30a46c" radius={[4, 4, 0, 0]} />
      </BarChart>
    </ResponsiveContainer>
  );
}

export { SEV_COLORS };
