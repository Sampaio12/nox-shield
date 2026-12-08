"""Validator: the second pass.

The scanner is deliberately sensitive. The validator re-reads each
finding in context and discards the ones that are clearly not a real
risk, with a reason. It never deletes code and never rewrites a
finding — a discarded finding is still reported, marked `discarded`,
so a human can review it. Nothing here decides on its own: the final
call is always the human's.
"""
from __future__ import annotations

import re

from .scanner import Finding

_PLACEHOLDERS = ("your-", "change_me", "changeme", "xxx", "example", "placeholder", "todo")


def _is_placeholder(value_line: str) -> bool:
    low = value_line.lower()
    return any(p in low for p in _PLACEHOLDERS)


def _has_nosec(line: str) -> bool:
    return "# nosec" in line or "# noqa" in line


def validate(findings: list[Finding]) -> tuple[list[Finding], list[Finding]]:
    """Return (confirmed, discarded). Each finding is annotated in place."""
    confirmed: list[Finding] = []
    discarded: list[Finding] = []
    for f in findings:
        reason = _discard_reason(f)
        if reason:
            f.status = "discarded"
            f.discard_reason = reason
            discarded.append(f)
        else:
            f.status = "confirmed"
            confirmed.append(f)
    return confirmed, discarded


def _discard_reason(f: Finding) -> str:
    code = f.code
    if _has_nosec(code):
        return "Explicitly marked safe by the developer (# nosec / # noqa) — review the marker."
    if f.rule_id in ("SEC001", "SEC014") and _is_placeholder(code):
        return "Value looks like a placeholder, not a real credential."
    if f.rule_id == "SEC008":
        if "usedforsecurity=false" in code.replace(" ", "").lower():
            return "hashlib used with usedforsecurity=False (non-security use, e.g. checksum)."
        if re.search(r"(?i)#.*\b(checksum|fingerprint|cache key)\b", code):
            return "Comment indicates a non-security use (checksum / cache key)."
    if f.rule_id == "SEC009":
        if re.search(r"(?i)\b(test|example|demo|game|simulation)\b", code):
            return "Random value used in a test/example/game context, not for a security token."
    if f.rule_id == "SEC012" and "environ" in code:
        return "Debug flag is read from the environment, not hardcoded on."
    if f.rule_id == "SEC015" and "localhost" in code.lower():
        return "Plain HTTP only against localhost (development)."
    if f.rule_id == "SEC002" and "example" in code.lower():
        return "AWS key pattern appears in an example string."
    return ""
