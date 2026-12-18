---
name: Bug report
about: A wrong finding, a missed finding or a crash in nox-shield
title: "[Bug] "
labels: bug
---

> ⚠️ **Evasion or exploitable flaw in the tool itself?** Do NOT use
> this template — report privately via GitHub Security Advisories
> (see SECURITY.md). Use this template for ordinary bugs, including
> false positives.

**Type**
- [ ] False positive (safe code flagged)
- [ ] Missed finding (vulnerable code not flagged)
- [ ] Validator discarded something it should not have
- [ ] Crash / wrong output format
- [ ] Other

**Rule involved** (if known)
Rule id (e.g. SEC003) and severity:

**Minimal sample**
The smallest code snippet that reproduces it — **fake credentials
only** (`sk-demo-…`, `AKIA…EXAMPLE`):

```python
# your snippet here
```

**Actual output**
Paste the scanner output (command used, e.g.
`python3 -m nox_shield.cli scan file.py --format both`).

**Expected output**
Which finding should (or should not) appear, and why — including, for
false positives, the reason the validator should have discarded it.

**Environment**
- nox-shield version:
- Python version:
- OS:
