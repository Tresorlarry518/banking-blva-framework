"""Render an assessment result into a PDF report using ReportLab.

The input is the dict produced by the rules engine (and returned by the
FastAPI POST /assess endpoint):

    {
      "target": "http://127.0.0.1:5000",
      "state_oracle": "api" | "db",
      "started_at": "2026-12-29T...",
      "summary": {"total_rules", "violated", "enforced", "inconclusive"},
      "rules": [
        {"rule_id", "name", "category", "severity", "verdict",
         "description", "remediation", "references": [{"label","title","url"}],
         "mapped_test_cases": [...],
         "scenarios": [{"scenario_name","expectation","passed","evidence":[...],"error"}]}
      ]
    }

Usage:
    from bltf.reporting import build_pdf, write_pdf
    pdf_bytes = build_pdf(result)
    write_pdf(result, "assessment_report.pdf")
"""
from __future__ import annotations

import io
from datetime import datetime

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.graphics.shapes import Drawing
from reportlab.graphics.charts.barcharts import VerticalBarChart
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable,
    KeepTogether,
)

# ---- palette (hex strings for inline <font color>, Colors for fills) -----
SEV_HEX = {
    "CRITICAL": "#b4232a", "HIGH": "#d9661f", "MEDIUM": "#b58a00",
    "LOW": "#1f6fb4", "INFO": "#5b6472",
}
VERDICT_HEX = {"VIOLATED": "#c0282d", "ENFORCED": "#1f7a4d", "INCONCLUSIVE": "#6b7280"}
SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
INK = colors.HexColor("#1b2330")
MUTED = colors.HexColor("#5b6472")
RULE_BG = colors.HexColor("#f2f5fa")
LINE = colors.HexColor("#d7dee8")


def _styles():
    ss = getSampleStyleSheet()
    return {
        "title": ParagraphStyle("t", parent=ss["Title"], fontSize=20, leading=24, textColor=INK),
        "subtitle": ParagraphStyle("st", parent=ss["Normal"], fontSize=10, leading=14, textColor=MUTED),
        "h2": ParagraphStyle("h2", parent=ss["Heading2"], fontSize=14, leading=18, textColor=INK, spaceBefore=14, spaceAfter=6),
        "rule": ParagraphStyle("rl", parent=ss["Heading3"], fontSize=12, leading=15, textColor=INK, spaceBefore=4, spaceAfter=2),
        "body": ParagraphStyle("b", parent=ss["Normal"], fontSize=9.5, leading=13, textColor=INK),
        "muted": ParagraphStyle("m", parent=ss["Normal"], fontSize=9, leading=12, textColor=MUTED),
        "scn": ParagraphStyle("scn", parent=ss["Normal"], fontSize=9.5, leading=13, textColor=INK, spaceBefore=3),
        "ev": ParagraphStyle("ev", parent=ss["Code"], fontSize=8.5, leading=11, textColor=colors.HexColor("#2a3340"), leftIndent=10),
        "refs": ParagraphStyle("rf", parent=ss["Normal"], fontSize=8.5, leading=12, textColor=colors.HexColor("#1f6fb4")),
        "big": ParagraphStyle("big", parent=ss["Normal"], fontSize=22, leading=24),
        "vb": ParagraphStyle("vb", parent=ss["Normal"], fontSize=8, leading=10, alignment=TA_LEFT),
    }


def _esc(s) -> str:
    return (str(s) if s is not None else "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _severity_chart(rules):
    counts = {s: 0 for s in SEV_ORDER}
    for r in rules:
        if r.get("verdict") == "VIOLATED":
            sev = (r.get("severity") or "INFO").upper()
            counts[sev] = counts.get(sev, 0) + 1
    labels = [s for s in SEV_ORDER if counts.get(s)]
    if not labels:
        return None
    d = Drawing(460, 150)
    bc = VerticalBarChart()
    bc.x, bc.y = 30, 20
    bc.width, bc.height = 400, 110
    bc.data = [[counts[s] for s in labels]]
    bc.barWidth = 14
    bc.groupSpacing = 18
    bc.valueAxis.valueMin = 0
    bc.valueAxis.valueStep = 1
    bc.valueAxis.valueMax = max(counts.values()) + 1
    bc.categoryAxis.categoryNames = labels
    bc.categoryAxis.labels.fontSize = 8
    bc.valueAxis.labels.fontSize = 8
    for i, s in enumerate(labels):
        bc.bars[(0, i)].fillColor = colors.HexColor(SEV_HEX.get(s, "#5b6472"))
    d.add(bc)
    return d


def _verdict_badge(verdict, styles):
    c = colors.HexColor(VERDICT_HEX.get(verdict, "#6b7280"))
    return Table(
        [[Paragraph(f'<font color="white"><b>{_esc(verdict)}</b></font>', styles["vb"])]],
        style=TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), c),
            ("LEFTPADDING", (0, 0), (-1, -1), 6), ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
        ]),
        hAlign="LEFT",
    )


def _rule_flowables(r, styles):
    out = []
    sev = (r.get("severity") or "INFO").upper()
    head = Table(
        [[
            Paragraph(f'<b>{_esc(r.get("rule_id"))}&nbsp;&nbsp;{_esc(r.get("name"))}</b>', styles["rule"]),
            _verdict_badge(r.get("verdict", ""), styles),
        ]],
        colWidths=[125 * mm, 35 * mm],
    )
    head.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("LEFTPADDING", (0, 0), (0, 0), 0)]))
    out.append(head)
    out.append(Paragraph(
        f'<font color="#5b6472">Category:</font> {_esc(r.get("category"))}'
        f'&nbsp;&nbsp;&nbsp;<font color="#5b6472">Severity:</font> '
        f'<font color="{SEV_HEX.get(sev, "#5b6472")}"><b>{_esc(sev)}</b></font>',
        styles["muted"]))
    if r.get("description"):
        out.append(Paragraph(_esc(r["description"]), styles["body"]))
    for sc in r.get("scenarios", []) or []:
        passed = sc.get("passed")
        mark = "ENFORCED" if passed else "VIOLATED"
        mcol = "#1f7a4d" if passed else "#c0282d"
        out.append(Paragraph(
            f'<b>{_esc(sc.get("scenario_name"))}</b> '
            f'<font color="#5b6472">[expect {_esc(sc.get("expectation"))}]</font> '
            f'<font color="{mcol}"><b>{mark}</b></font>',
            styles["scn"]))
        for e in sc.get("evidence", []) or []:
            out.append(Paragraph("&#8250; " + _esc(e), styles["ev"]))
        if sc.get("error"):
            out.append(Paragraph("! " + _esc(sc["error"]), styles["ev"]))
    if r.get("remediation"):
        out.append(Spacer(1, 2))
        out.append(Paragraph(f'<b>Remediation.</b> {_esc(r["remediation"])}', styles["body"]))
    refs = r.get("references", []) or []
    if refs:
        parts = []
        for ref in refs:
            label = _esc(ref.get("label"))
            url = ref.get("url")
            parts.append(f'<link href="{_esc(url)}">{label}</link>' if url else label)
        out.append(Paragraph("References: " + " &#183; ".join(parts), styles["refs"]))
    if r.get("mapped_test_cases"):
        out.append(Paragraph("Mapped test cases: " + _esc(", ".join(r["mapped_test_cases"])), styles["muted"]))
    out.append(Spacer(1, 4))
    out.append(HRFlowable(width="100%", thickness=0.5, color=LINE, spaceBefore=2, spaceAfter=6))
    return [KeepTogether(out)]


def build_pdf(result: dict) -> bytes:
    """Render an assessment result dict into PDF bytes."""
    styles = _styles()
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf, pagesize=A4,
        leftMargin=20 * mm, rightMargin=18 * mm, topMargin=18 * mm, bottomMargin=16 * mm,
        title="Business Logic Vulnerability Assessment Report",
    )
    story = []
    summary = result.get("summary", {}) or {}
    oracle = "database (ground truth)" if str(result.get("state_oracle", "")).lower().startswith("d") else "API state"
    started = result.get("started_at") or datetime.utcnow().isoformat()

    story.append(Paragraph("Business Logic Vulnerability Assessment Report", styles["title"]))
    story.append(Paragraph(
        f"Target: {_esc(result.get('target'))} &nbsp;&#183;&nbsp; Oracle: {oracle} "
        f"&nbsp;&#183;&nbsp; Generated: {_esc(started)}", styles["subtitle"]))
    story.append(Spacer(1, 6))
    story.append(HRFlowable(width="100%", thickness=1, color=LINE, spaceAfter=10))

    cells = [
        ("Rules evaluated", summary.get("total_rules", 0), "#1b2330"),
        ("Violated", summary.get("violated", 0), VERDICT_HEX["VIOLATED"]),
        ("Enforced", summary.get("enforced", 0), VERDICT_HEX["ENFORCED"]),
        ("Inconclusive", summary.get("inconclusive", 0), "#5b6472"),
    ]
    row_label = [Paragraph(f'<font color="#5b6472">{lbl}</font>', styles["muted"]) for lbl, _, _ in cells]
    row_val = [Paragraph(f'<font color="{c}"><b>{val}</b></font>', styles["big"]) for _, val, c in cells]
    t = Table([row_label, row_val], colWidths=[43 * mm] * 4)
    t.setStyle(TableStyle([
        ("BOX", (0, 0), (-1, -1), 0.5, LINE),
        ("INNERGRID", (0, 0), (-1, -1), 0.5, LINE),
        ("BACKGROUND", (0, 0), (-1, -1), RULE_BG),
        ("LEFTPADDING", (0, 0), (-1, -1), 8), ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
    ]))
    story.append(t)
    story.append(Spacer(1, 10))

    chart = _severity_chart(result.get("rules", []) or [])
    if chart is not None:
        story.append(Paragraph("Findings by severity", styles["h2"]))
        story.append(chart)

    story.append(Paragraph("Business rules", styles["h2"]))
    for r in result.get("rules", []) or []:
        story.extend(_rule_flowables(r, styles))

    story.append(Spacer(1, 8))
    story.append(Paragraph(
        "Generated by the Business Logic Vulnerability Assessment Framework — "
        "Business Rules Engine (BR-001–BR-007). Authorised local testing only.", styles["muted"]))

    doc.build(story)
    return buf.getvalue()


def write_pdf(result: dict, path: str) -> str:
    with open(path, "wb") as fh:
        fh.write(build_pdf(result))
    return path
