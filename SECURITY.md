# Security Policy

## What counts as a vulnerability here

nox-shield is a defensive scanner: people trust its verdicts about
their code. Security problems in nox-shield itself include:

- an evasion — a real vulnerability pattern (hardcoded secret, SQL
  injection, command injection…) that the scanner **and** the
  validator wave through as safe;
- a crash or code-execution path triggered by scanning a crafted file
  (the scanner must never execute the code it reads);
- a validator change that silently discards true findings without a
  stated reason.

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x (current release: v0.1.0) | ✅ Yes |

nox-shield is pre-1.0; only the latest release receives security
fixes, so please reproduce the problem on the current version before
reporting.

## Reporting a vulnerability

**Do not open a public issue with the details.** Report privately
through this repository's **GitHub Security Advisories**
(*Security → Advisories → Report a vulnerability*).

Please include: the rule id involved (if any), a minimal code sample
that demonstrates the problem — **with fake credentials only**
(`sk-demo-…`, `AKIA…EXAMPLE`) — and the scanner output you expected
versus what you got.

## Response expectations

This is a small, volunteer-maintained project. The goal is to
**acknowledge a private report within 7 days** and to fix confirmed
evasions in the next release, disclosing them in the release notes
once fixed. That timeline is an aspiration, not a guaranteed SLA.

## Scope note

nox-shield reports findings; it does not fix code, and a clean scan
is not a guarantee that code is secure — it means none of the current
rules matched. Reports that a scan missed a pattern are welcome as
regular issues **when they do not include a working evasion against a
real system**; evasions go through the private advisory route above.
