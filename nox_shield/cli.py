#!/usr/bin/env python3
"""nox-shield CLI — local, offline security audit for Python code."""
from __future__ import annotations

import argparse
import os
import sys
import tempfile
from pathlib import Path

from .report import to_json, to_markdown
from .scanner import RULES, scan_path
from .validator import validate

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def cmd_rules(_args) -> int:
    print(f"{'ID':<8} {'SEVERITY':<9} TITLE")
    for rule in RULES:
        print(f"{rule.id:<8} {rule.severity:<9} {rule.title}")
    print(f"\n{len(RULES)} rules. All local, all inspectable in nox_shield/scanner.py")
    return 0


def _write_report(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise ValueError(f"Refusing to write through report symlink: {path}")
    fd, temp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=path.parent)
    temp_path = Path(temp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as output:
            output.write(content)
            output.flush()
            os.fsync(output.fileno())
        if path.is_symlink():
            raise ValueError(f"Report path became a symlink: {path}")
        os.replace(temp_path, path)
    except BaseException:
        try:
            temp_path.unlink()
        except FileNotFoundError:
            pass
        raise


def cmd_scan(args) -> int:
    try:
        findings = scan_path(args.path)
        confirmed_all, _discarded_all = validate(findings)

        # Display/report filtering must never weaken the independent CI gate.
        if args.min_severity:
            floor = SEVERITY_ORDER[args.min_severity]
            visible = [f for f in findings if SEVERITY_ORDER[f.severity] <= floor]
        else:
            visible = findings
        confirmed_visible = [f for f in visible if f.status == "confirmed"]

        print(f"nox-shield — scanned {args.path}")
        print(f"Findings: {len(visible)} visible · {len(confirmed_visible)} confirmed · "
              f"{len(visible) - len(confirmed_visible)} discarded by validator")
        for finding in sorted(confirmed_visible,
                              key=lambda f: (SEVERITY_ORDER[f.severity], f.file, f.line)):
            print(f"  [{finding.severity.upper():<8}] {finding.rule_id} "
                  f"{finding.file}:{finding.line} — {finding.title}")

        if args.format in ("md", "both"):
            out = Path(args.output) / "nox-shield-report.md"
            _write_report(out, to_markdown(visible, args.path))
            print(f"Markdown report: {out}")
        if args.format in ("json", "both"):
            out = Path(args.output) / "nox-shield-report.json"
            _write_report(out, to_json(visible, args.path))
            print(f"JSON report: {out}")

        if args.fail_on:
            floor = SEVERITY_ORDER[args.fail_on]
            blocking = [f for f in confirmed_all if SEVERITY_ORDER[f.severity] <= floor]
            if blocking:
                print(f"Failing: {len(blocking)} confirmed finding(s) at or above {args.fail_on}.")
                return 1
        return 0
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="nox-shield",
        description="Local, offline security audit for Python code.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    scan_parser = sub.add_parser("scan", help="Scan a file or directory")
    scan_parser.add_argument("path", help="File or directory to scan")
    scan_parser.add_argument("--format", choices=["text", "md", "json", "both"], default="text")
    scan_parser.add_argument("--output", default=".", help="Directory for report files")
    scan_parser.add_argument("--min-severity", choices=list(SEVERITY_ORDER),
                             help="Hide lower-severity findings from output/reports")
    scan_parser.add_argument("--fail-on", choices=list(SEVERITY_ORDER),
                             help="Exit 1 if any confirmed finding at or above this severity exists")
    scan_parser.set_defaults(func=cmd_scan)
    rules_parser = sub.add_parser("rules", help="List all rules")
    rules_parser.set_defaults(func=cmd_rules)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
