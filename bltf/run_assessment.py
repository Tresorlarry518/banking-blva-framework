#!/usr/bin/env python3
"""Command-line entry point for the business logic assessment framework.

Examples
--------
    python run_assessment.py                       # test local vuln-bank, print summary
    python run_assessment.py --md report.md        # also write a Markdown report
    python run_assessment.py --json findings.json  # also write machine-readable JSON
    python run_assessment.py --only T-TRANSFER-001 T-CARD-001
    python run_assessment.py --no-admin --no-merchant
"""
from __future__ import annotations

import argparse
import sys

from bltf.config import Config, UnsafeTargetError
from bltf.core.finding import Status
from bltf.core.reporter import console_report, json_report, markdown_report
from bltf.core.runner import AssessmentRunner


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Business logic vulnerability assessment for vuln-bank.")
    p.add_argument("--url", default="http://127.0.0.1:5000", help="Base URL of the target (default: %(default)s)")
    p.add_argument("--timeout", type=float, default=15.0)
    p.add_argument("--admin-user", default="admin")
    p.add_argument("--admin-pass", default="admin123")
    p.add_argument("--no-admin", action="store_true", help="Skip tests that need an admin approver.")
    p.add_argument("--no-merchant", action="store_true", help="Skip merchant payment tests.")
    p.add_argument("--race-threads", type=int, default=20, help="Concurrency for race-condition tests.")
    p.add_argument("--only", nargs="*", help="Run only these test ids.")
    p.add_argument("--md", metavar="PATH", help="Write a Markdown report to PATH.")
    p.add_argument("--json", metavar="PATH", help="Write a JSON report to PATH.")
    p.add_argument("--allow-external", action="store_true",
                   help="Permit a non-local target (requires written authorisation).")
    args = p.parse_args(argv)

    config = Config(
        base_url=args.url,
        timeout=args.timeout,
        admin_username=args.admin_user,
        admin_password=args.admin_pass,
        run_admin_tests=not args.no_admin,
        run_merchant_tests=not args.no_merchant,
        race_threads=args.race_threads,
        allow_external=args.allow_external,
    )

    try:
        runner = AssessmentRunner(config)
    except UnsafeTargetError as e:
        print(f"Refusing to run: {e}", file=sys.stderr)
        return 2

    try:
        findings = runner.run(only=args.only)
    except Exception as e:  # noqa: BLE001
        print(f"Assessment failed: {e}", file=sys.stderr)
        return 1

    print(console_report(findings, config.base_url))

    if args.md:
        with open(args.md, "w") as fh:
            fh.write(markdown_report(findings, config.base_url))
        print(f"\nMarkdown report written to {args.md}")
    if args.json:
        with open(args.json, "w") as fh:
            fh.write(json_report(findings, config.base_url))
        print(f"JSON report written to {args.json}")

    # Exit non-zero if anything is vulnerable, so it is CI-friendly.
    return 1 if any(f.status == Status.VULNERABLE for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
