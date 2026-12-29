#!/usr/bin/env python3
"""Run an OWASP ZAP scan against a local target and print/save the findings.

Layer 4 of the framework. Requires a running ZAP daemon, e.g.:

    zap.sh -daemon -host 127.0.0.1 -port 8080 -config api.key=changeme

Then:

    python run_zap.py --url http://127.0.0.1:5000 --zap http://127.0.0.1:8080 \
        --api-key changeme --json zap_findings.json

ZAP covers the technical/configuration flaws the Business Rules Engine does not;
use it alongside run_rules.py for complementary coverage.
"""
from __future__ import annotations

import argparse
import json
import sys

from bltf.config import UnsafeTargetError
from bltf.integrations import ZapError, ZapScanner


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Run OWASP ZAP against a local target (Layer 4).")
    p.add_argument("--url", default="http://127.0.0.1:5000", help="Scan target (the bank).")
    p.add_argument("--zap", default="http://127.0.0.1:8080", help="ZAP daemon API base URL.")
    p.add_argument("--api-key", default="", help="ZAP API key (config api.key).")
    p.add_argument("--no-spider", action="store_true", help="Skip the spider phase.")
    p.add_argument("--no-active", action="store_true", help="Skip the active-scan phase.")
    p.add_argument("--allow-external", action="store_true",
                   help="Authorised non-local target only.")
    p.add_argument("--json", dest="json_out", help="Write normalised findings to this JSON file.")
    args = p.parse_args(argv)

    scanner = ZapScanner(zap_base=args.zap, api_key=args.api_key)
    try:
        findings = scanner.scan(
            args.url,
            allow_external=args.allow_external,
            do_spider=not args.no_spider,
            do_active=not args.no_active,
        )
    except UnsafeTargetError as e:
        print(f"Refused: {e}", file=sys.stderr)
        return 2
    except ZapError as e:
        print(f"ZAP error: {e}", file=sys.stderr)
        return 3

    by_sev: dict = {}
    for f in findings:
        by_sev[f.severity.name] = by_sev.get(f.severity.name, 0) + 1
    print(f"OWASP ZAP: {len(findings)} alert(s) against {args.url}")
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        if by_sev.get(sev):
            print(f"  {sev:<8} {by_sev[sev]}")

    if args.json_out:
        payload = {
            "tool": "OWASP ZAP",
            "target": args.url,
            "total_alerts": len(findings),
            "by_severity": by_sev,
            "alerts": [f.to_dict() for f in findings],
        }
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
        print(f"Wrote {args.json_out}")

    return 1 if any(f.severity.name in ("CRITICAL", "HIGH") for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
