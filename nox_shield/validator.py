"""Validator: contextual false-positive triage.

This pass never treats a comment marker as proof that a finding is safe.
Discarded findings remain in reports with an explicit reason for human review.
"""
from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import urlparse

from .scanner import Finding

_PLACEHOLDERS = {
    "your-api-key", "your-secret", "your-token", "change_me", "changeme",
    "xxx", "example", "placeholder", "todo", "replace-me", "replace_me",
}


def _assigned_string_value(value_line: str) -> str | None:
    match = re.search(r"""=\s*(['"])(.*?)\1""", value_line)
    return match.group(2).strip().lower() if match else None


def _is_placeholder(value_line: str) -> bool:
    value = _assigned_string_value(value_line)
    if value is None:
        return False
    return value in _PLACEHOLDERS or value.startswith(("your-", "replace-", "replace_"))


def _is_localhost_http_only(code: str) -> bool:
    urls = re.findall(r"""https?://(?:\[[0-9a-fA-F:.]+\]|[a-zA-Z0-9.-]+)(?::\d+)?[^\s'"]*""", code)
    if not urls:
        return False
    local_hosts = {"localhost", "127.0.0.1", "::1"}
    for value in urls:
        try:
            host = (urlparse(value).hostname or "").lower()
        except ValueError:
            return False
        if host not in local_hosts or not value.lower().startswith("http://"):
            return False
    return True


def _is_test_or_example_file(filename: str) -> bool:
    path = Path(filename)
    parts = {part.lower() for part in path.parts}
    return bool(parts & {"test", "tests", "example", "examples", "demo", "demos"}) or path.name.lower().startswith("test_")


def validate(findings: list[Finding]) -> tuple[list[Finding], list[Finding]]:
    """Return (confirmed, discarded). Each finding is annotated in place."""
    confirmed: list[Finding] = []
    discarded: list[Finding] = []
    for finding in findings:
        reason = _discard_reason(finding)
        if reason:
            finding.status = "discarded"
            finding.discard_reason = reason
            discarded.append(finding)
        else:
            finding.status = "confirmed"
            confirmed.append(finding)
    return confirmed, discarded


def _discard_reason(f: Finding) -> str:
    code = f.code
    if f.rule_id in ("SEC001", "SEC014") and _is_placeholder(code):
        return "Assigned value is an explicit placeholder, not a credential."
    if f.rule_id == "SEC008" and "usedforsecurity=false" in code.replace(" ", "").lower():
        return "hashlib used with usedforsecurity=False (non-security use)."
    if f.rule_id == "SEC009" and _is_test_or_example_file(f.file):
        return "Randomness finding is in a test/example fixture; review production call sites separately."
    if f.rule_id == "SEC015" and _is_localhost_http_only(code):
        return "Plain HTTP targets an exact loopback development host."
    if f.rule_id == "SEC002":
        keys = re.findall(r"\bAKIA[0-9A-Z]{16}\b", code)
        if keys and all(key.endswith("EXAMPLE") for key in keys):
            return "AWS key identifier is the documented example value."
    return ""
