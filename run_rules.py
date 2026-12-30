#!/usr/bin/env python3
"""CLI for the configurable Business Rules Engine (BR-001 .. BR-007).

Examples
--------
  # Assess the vulnerable bank, state verified via the API (default)
  python run_rules.py --url http://127.0.0.1:5000

  # Assess the secured bank, state verified against the database (ground truth)
  python run_rules.py --url http://127.0.0.1:5001 \
      --db-url "postgresql://postgres:postgres@127.0.0.1:5432/secure_bank"

  # Use a custom policy file and write reports
  python run_rules.py --url http://127.0.0.1:5000 --config rules_config.json \
      --json rules_findings.json --md rules_report.md
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import sys
from urllib.parse import urlparse

from bltf.rules import RulesConfig, RulesEngine
from bltf.rules.scenario import Verdict

_GREEN = "\033[32m"; _RED = "\033[31m"; _YEL = "\033[33m"; _DIM = "\033[2m"; _RST = "\033[0m"
_MARK = {Verdict.ENFORCED: f"{_GREEN}ENFORCED{_RST}",
         Verdict.VIOLATED: f"{_RED}VIOLATED{_RST}",
         Verdict.INCONCLUSIVE: f"{_YEL}INCONCLUSIVE{_RST}"}


def _assert_local(url: str, allow_external: bool) -> None:
    host = urlparse(url).hostname or ""
    if allow_external:
        return
    ok = host in ("localhost",)
    try:
        ip = ipaddress.ip_address(host)
        ok = ok or ip.is_loopback or ip.is_private
    except ValueError:
        pass
    if not ok:
        sys.exit(f"Refusing to target non-local host '{host}'. "
                 f"Use --allow-external only for an authorised target.")


def _console(results, summary, cfg, url, probe_kind):
    print(f"\nBusiness Rules Engine — target {url}  (state oracle: {probe_kind}, "
          f"currency: {cfg.currency})")
    print("=" * 78)
    for r in results:
        tag = ""
        if getattr(r, "trials", 1) > 1:
            if r.verdict == Verdict.ENFORCED:
                tag = f"  {_DIM}[enforced in {r.trials_enforced}/{r.trials} trials]{_RST}"
            else:
                tag = f"  {_DIM}[violated in {r.trials_violated}/{r.trials} trials]{_RST}"
        print(f"{r.rule_id}  {r.name:<38} {_MARK[r.verdict]}{tag}")
        for s in r.scenarios:
            tick = f"{_GREEN}ok{_RST}" if s.passed else (f"{_YEL}skip{_RST}" if s.error else f"{_RED}FAIL{_RST}")
            exp = s.expectation.value
            print(f"    [{tick}] {exp:<6} {s.scenario_name}")
            for line in s.evidence:
                print(f"         {_DIM}{line}{_RST}")
            if s.error:
                print(f"         {_YEL}{s.error}{_RST}")
    print("=" * 78)
    print(f"Rules: {summary['total_rules']}  "
          f"{_RED}violated={summary['violated']}{_RST}  "
          f"{_GREEN}enforced={summary['enforced']}{_RST}  "
          f"{_YEL}inconclusive={summary['inconclusive']}{_RST}\n")


def _markdown(results, summary, cfg, url, probe_kind) -> str:
    out = ["# Business Rules Engine — Assessment Report", ""]
    out += [f"- **Target:** {url}",
            f"- **State oracle:** {probe_kind}",
            f"- **Currency:** {cfg.currency}",
            f"- **Config:** {cfg.source_path or 'built-in defaults'}",
            f"- **Result:** {summary['violated']} violated, "
            f"{summary['enforced']} enforced, {summary['inconclusive']} inconclusive "
            f"of {summary['total_rules']} rules", ""]
    out += ["| Rule | Name | Verdict | Severity | Mapped test cases |",
            "|------|------|---------|----------|-------------------|"]
    for r in results:
        out.append(f"| {r.rule_id} | {r.name} | {r.verdict.value} | "
                   f"{r.severity.name} | {', '.join(r.mapped_test_cases) or '—'} |")
    out.append("")
    for r in results:
        out += [f"## {r.rule_id} — {r.name}  ({r.verdict.value})", "",
                r.description, "",
                f"- **Category:** {r.category}",
                f"- **Severity:** {r.severity.name}",
                f"- **Parameters:** `{json.dumps(r.params)}`",
                f"- **References:** {', '.join(str(x) for x in r.references)}",
                f"- **Remediation:** {r.remediation}", ""]
        for s in r.scenarios:
            verdict = "PASS" if s.passed else ("SKIP" if s.error else "FAIL")
            out.append(f"**{s.expectation.value} — {s.scenario_name}: {verdict}** "
                       f"(HTTP {s.http_status})")
            for line in s.evidence:
                out.append(f"  - {line}")
            if s.error:
                out.append(f"  - _skipped: {s.error}_")
            out.append("")
    return "\n".join(out)


def main() -> int:
    p = argparse.ArgumentParser(description="Configurable Business Rules Engine")
    p.add_argument("--url", default="http://127.0.0.1:5000", help="target bank base URL")
    p.add_argument("--config", help="path to rules_config.json")
    p.add_argument("--db-url", help="PostgreSQL URL for ground-truth state verification")
    p.add_argument("--only", nargs="*", help="run only these rule ids, e.g. BR-003")
    p.add_argument("--trials", type=int, default=1,
                   help="repeat each rule N times with fresh accounts (default 1); "
                        "stronger evidence, e.g. --trials 10 reports 'violated in N/N trials'")
    p.add_argument("--json", dest="json_path", help="write JSON findings")
    p.add_argument("--md", dest="md_path", help="write Markdown report")
    p.add_argument("--allow-external", action="store_true", help="permit a non-local target")
    args = p.parse_args()

    _assert_local(args.url, args.allow_external)
    cfg = RulesConfig.load(args.config)
    engine = RulesEngine(args.url, cfg, db_url=args.db_url)
    results = engine.run(only=args.only, trials=args.trials)
    summary = engine.summary(results)
    probe_kind = "database" if args.db_url else "api"

    _console(results, summary, cfg, args.url, probe_kind)
    if args.trials > 1:
        print(f"Trials per rule: {args.trials}  "
              f"({summary['rule_evaluations']} independent rule-evaluations in total)\n")

    if args.json_path:
        payload = {"target": args.url, "state_oracle": probe_kind,
                   "trials": args.trials,
                   "config": cfg.to_dict(), "summary": summary,
                   "rules": [r.to_dict() for r in results]}
        from bltf.core.cvss import enrich_result
        enrich_result(payload)  # add a CVSS v3.1 base score to each rule
        with open(args.json_path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
        print(f"JSON written to {args.json_path}")
    if args.md_path:
        with open(args.md_path, "w", encoding="utf-8") as fh:
            fh.write(_markdown(results, summary, cfg, args.url, probe_kind))
        print(f"Markdown written to {args.md_path}")

    return 1 if summary["violated"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
