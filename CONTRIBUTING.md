# Contributing to nox-shield

Thanks for helping make nox-shield better. This project is defensive
only: it finds security problems in Python code so a human can fix
them. It must never become a tool for attacking anyone.

## Prerequisites

- **Python 3.9 or newer.** That is all — nox-shield has **zero
  dependencies** and runs fully offline, so there is nothing to
  `pip install`.
- **Git** and a GitHub account.

## Ground rules

- **Defensive only.** No exploit code, no payloads, no instructions
  for attacking real systems.
- **Local first.** No new network calls, no telemetry, no API keys.
  The scanner must keep working fully offline.
- **No real secrets.** Examples and tests use fake placeholders only
  (`sk-demo-…`, `AKIA…EXAMPLE`). Never commit a real credential — if
  you do, revoke it immediately and tell us.
- **Human in the loop.** The tool reports findings; it never
  auto-fixes code and never deletes anything. Do not add auto-fix
  behaviour.
- **The validator is a feature, not a nuisance.** The second pass that
  discards likely false positives — with a stated reason for each —
  is what makes the output trustworthy. A rule that floods the report
  with false positives is a bad rule, however real the pattern is.

## Running the tests

```bash
python3 -m unittest discover -s tests -v
```

Also run the scanner against the bundled examples — the intentionally
vulnerable file must produce findings, and the safe file must stay
clean:

```bash
python3 -m nox_shield.cli scan examples/vulnerable.py
python3 -m nox_shield.cli scan examples/safe.py
```

## Workflow (D4)

This repository follows the maintainer's **D4 workflow** — nothing is
pushed straight to `main`:

1. **Branch** — fork the repo and create a branch named after the
   change: `git checkout -b fix/short-description`
   (e.g. `feat/sec019-timing-attack`, `fix/validator-fp-on-tests`).
2. **Change** — add or update a rule in `nox_shield/scanner.py` (id,
   severity, description, fix guidance) or improve the validator in
   `nox_shield/validator.py`. Keep the change small and focused.
3. **Test** — add a test in `tests/test_scanner.py` covering the new
   behaviour, **including the false-positive case the validator should
   discard**, then run the suite and the example scans above.
4. **Pull request** — open the PR against `main`, fill in the PR
   template (what changed, why, tests run, scanner output on the
   examples), and wait for the maintainer's review. PRs are merged
   only after explicit approval.

## Code style

- Standard library only; plain, inspectable regex rules over clever
  machinery — a user must be able to read a rule and understand
  exactly what it matches.
- Every rule carries an id (`SECxxx`), a severity, a plain-language
  description and fix guidance. No rule ships without all four.
- English in code and documentation.

## Reporting a security issue in nox-shield itself

Do not open a public issue for a vulnerability in this tool. Follow
[SECURITY.md](SECURITY.md) and report privately through GitHub
Security Advisories; we will fix it before disclosing it.
