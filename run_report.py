#!/usr/bin/env python3
"""Generate a PDF assessment report from the Business Rules Engine.

Either render an existing result file, or run an assessment and render it.

Examples
--------
  # Run an assessment against the vulnerable bank and write a PDF
  python run_report.py --url http://127.0.0.1:5000 --out report.pdf

  # Ground-truth oracle (database)
  python run_report.py --url http://127.0.0.1:5001 \
      --db-url "postgresql://postgres:postgres@127.0.0.1:5432/secure_bank" \
      --out secured_report.pdf

  # Render a PDF from a result JSON previously written by run_rules.py --json
  python run_report.py --from-json reports/rules_before.json --out before.pdf

Requires:  pip install reportlab
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import sys
from datetime import datetime, timezone
from urllib.parse import urlparse

from bltf.reporting import write_pdf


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


def _run(args) -> dict:
    from bltf.rules import RulesConfig, RulesEngine
    _assert_local(args.url, args.allow_external)
    cfg = RulesConfig.load(args.config)
    engine = RulesEngine(args.url, cfg, db_url=args.db_url)
    results = engine.run(only=args.only)
    summary = engine.summary(results)
    return {
        "target": args.url,
        "state_oracle": "database" if args.db_url else "api",
        "started_at": datetime.now(timezone.utc).isoformat(),
        "config": cfg.to_dict(),
        "summary": summary,
        "rules": [r.to_dict() for r in results],
    }


def main() -> int:
    p = argparse.ArgumentParser(description="Generate a PDF assessment report")
    p.add_argument("--from-json", dest="from_json", help="render a result JSON instead of running")
    p.add_argument("--url", default="http://127.0.0.1:5000", help="target bank base URL (when running)")
    p.add_argument("--config", help="path to rules_config.json")
    p.add_argument("--db-url", help="PostgreSQL URL for ground-truth state verification")
    p.add_argument("--only", nargs="*", help="run only these rule ids, e.g. BR-003")
    p.add_argument("--allow-external", action="store_true", help="permit a non-local target")
    p.add_argument("--out", default="assessment_report.pdf", help="output PDF path")
    args = p.parse_args()

    if args.from_json:
        with open(args.from_json, encoding="utf-8") as fh:
            result = json.load(fh)
    else:
        result = _run(args)

    write_pdf(result, args.out)
    s = result.get("summary", {})
    print(f"PDF report written to {args.out}  "
          f"(violated={s.get('violated')}, enforced={s.get('enforced')}, "
          f"of {s.get('total_rules')} rules)")
    return 1 if s.get("violated") else 0


if __name__ == "__main__":
    raise SystemExit(main())
