#!/usr/bin/env python3
"""nox-shield CLI — local, offline security audit for Python code.

Usage:
    python -m nox_shield.cli scan <path> [--format md|json|both] [--output DIR]
    python -m nox_shield.cli scan examples/vulnerable.py
    python -m nox_shield.cli rules
    python -m nox_shield.cli scan . --min-severity high --fail-on high
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .report import to_json, to_markdown
from .scanner import RULES, scan_path
from .validator import validate

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def cmd_rules(_args) -> int:
    print(f"{'ID':<8} {'SEVERITY':<9} TITLE")
    for r in RULES:
        print(f"{r.id:<8} {r.severity:<9} {r.title}")
    print(f"\n{len(RULES)} rules. All local, all inspectable in nox_shield/scanner.py")
    return 0


def cmd_scan(args) -> int:
    try:
        findings = scan_path(args.path)
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    confirmed, _discarded = validate(findings)
    if args.min_severity:
        floor = SEVERITY_ORDER[args.min_severity]
        confirmed = [f for f in confirmed if SEVERITY_ORDER[f.severity] <= floor]

    print(f"nox-shield — scanned {args.path}")
    print(f"Findings: {len(findings)} total · {len(confirmed)} confirmed · "
          f"{len(findings) - len(confirmed)} discarded by validator")
    for f in sorted(confirmed, key=lambda x: (SEVERITY_ORDER[x.severity], x.file, x.line)):
        print(f"  [{f.severity.upper():<8}] {f.rule_id} {f.file}:{f.line} — {f.title}")

    if args.format in ("md", "both"):
        out = Path(args.output) / "nox-shield-report.md"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(to_markdown(findings, args.path), encoding="utf-8")
        print(f"Markdown report: {out}")
    if args.format in ("json", "both"):
        out = Path(args.output) / "nox-shield-report.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(to_json(findings, args.path), encoding="utf-8")
        print(f"JSON report: {out}")

    if args.fail_on:
        floor = SEVERITY_ORDER[args.fail_on]
        worst = [f for f in confirmed if SEVERITY_ORDER[f.severity] <= floor]
        if worst:
            print(f"Failing: {len(worst)} confirmed finding(s) at or above {args.fail_on}.")
            return 1
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="nox-shield",
                                     description="Local, offline security audit for Python code.")
    sub = parser.add_subparsers(dest="command", required=True)
    p_scan = sub.add_parser("scan", help="Scan a file or directory")
    p_scan.add_argument("path", help="File or directory to scan")
    p_scan.add_argument("--format", choices=["text", "md", "json", "both"], default="text")
    p_scan.add_argument("--output", default=".", help="Directory for report files")
    p_scan.add_argument("--min-severity", choices=list(SEVERITY_ORDER))
    p_scan.add_argument("--fail-on", choices=list(SEVERITY_ORDER),
                        help="Exit 1 if a finding at or above this severity is confirmed")
    p_scan.set_defaults(func=cmd_scan)
    p_rules = sub.add_parser("rules", help="List all detection rules")
    p_rules.set_defaults(func=cmd_rules)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
