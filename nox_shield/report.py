"""Report: render findings as Markdown and JSON. No network, no upload."""
from __future__ import annotations

import json
from datetime import datetime, timezone

from .scanner import Finding

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
SENSITIVE_RULES = {"SEC001", "SEC002", "SEC014", "SEC017", "SEC018"}


def _safe_code(finding: Finding) -> str:
    if finding.rule_id in SENSITIVE_RULES:
        return "[REDACTED: potentially sensitive source line; inspect the local file]"
    return finding.code


def _summary(findings: list[Finding]) -> dict:
    confirmed = [f for f in findings if f.status == "confirmed"]
    discarded = [f for f in findings if f.status == "discarded"]
    by_sev: dict[str, int] = {}
    for f in confirmed:
        by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
    return {"total": len(findings), "confirmed": len(confirmed),
            "discarded": len(discarded), "by_severity": by_sev}


def to_json(findings: list[Finding], target: str) -> str:
    data = {
        "tool": "nox-shield",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "target": target,
        "summary": _summary(findings),
        "findings": [
            {"rule_id": f.rule_id, "severity": f.severity, "title": f.title,
             "file": f.file, "line": f.line, "code": _safe_code(f),
             "description": f.description, "fix": f.fix,
             "status": f.status, "discard_reason": f.discard_reason}
            for f in sorted(findings, key=lambda x: (SEVERITY_ORDER[x.severity], x.file, x.line))
        ],
    }
    return json.dumps(data, indent=2, ensure_ascii=False)


def to_markdown(findings: list[Finding], target: str) -> str:
    s = _summary(findings)
    lines = [
        "# nox-shield — Security Audit Report", "",
        f"**Target:** `{target}`",
        f"**Generated:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
        f"**Findings:** {s['total']} total · {s['confirmed']} confirmed · {s['discarded']} discarded by the validator",
        "",
        "## Summary by severity", "",
    ]
    for sev in ("critical", "high", "medium", "low"):
        lines.append(f"- **{sev}:** {s['by_severity'].get(sev, 0)}")
    lines += ["", "## Findings", ""]
    confirmed = [f for f in findings if f.status == "confirmed"]
    if not confirmed:
        lines.append("No confirmed findings. Review the discarded ones below before trusting this result.")
    for f in sorted(confirmed, key=lambda x: (SEVERITY_ORDER[x.severity], x.file, x.line)):
        lines += [
            f"### {f.rule_id} — {f.title} `[{f.severity}]`", "",
            f"- **File:** `{f.file}:{f.line}`",
            f"- **Code:** `{_safe_code(f)}`",
            f"- **Why it matters:** {f.description}",
            f"- **Fix:** {f.fix}", "",
        ]
    discarded = [f for f in findings if f.status == "discarded"]
    if discarded:
        lines += ["## Discarded by the validator (review them)", ""]
        for f in discarded:
            lines.append(f"- `{f.file}:{f.line}` {f.rule_id} — {f.discard_reason}")
    lines += ["", "---", "",
              "_Generated locally by nox-shield. Nothing was sent to any server. "
              "A human must review and approve every fix._"]
    return "\n".join(lines)
