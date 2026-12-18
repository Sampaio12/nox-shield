---
name: Feature request
about: A new rule, a validator improvement or a new capability
title: "[Feature] "
labels: enhancement
---

**The problem in real code**
What insecure pattern (or false-positive pattern) are you seeing in
real Python code that nox-shield handles badly today? Include a
minimal example with fake credentials only.

**Proposed change**
For a new rule: the pattern it should match, a suggested severity,
and — just as important — the **false-positive case the validator
should discard** (a rule without a discard case floods reports and
will not be accepted as-is).

**Why it belongs here**
nox-shield is local, offline, zero-dependency and report-only (never
auto-fix). Explain how the proposal fits those constraints.

**Alternatives considered**
Other tools or manual review, and why they are not enough.
