# Contributing to nox-shield

Thanks for helping make nox-shield better. This project is defensive
only: it finds security problems in code so a human can fix them. It
must never become a tool for attacking anyone.

## Ground rules

- **Defensive only.** No exploit code, no payloads, no instructions for attacking real systems.
- **Local first.** No new network calls, no telemetry, no API keys. The scanner must keep working fully offline.
- **No real secrets.** Examples and tests use fake placeholders only (`sk-demo-…`, `AKIA…EXAMPLE`). Never commit a real credential — if you do, revoke it immediately and tell us.
- **Human in the loop.** The tool reports findings; it never auto-fixes code and never deletes anything.

## How to contribute

1. Fork the repo and create a branch: `git checkout -b fix/short-description`
2. Add or update a rule in `nox_shield/scanner.py` (id, severity, description, fix) — or improve the validator in `nox_shield/validator.py`.
3. Add a test in `tests/test_scanner.py` covering the new behaviour, including the false-positive case the validator should discard.
4. Run the tests and the scanner on the examples:
   ```bash
   python3 -m unittest discover -s tests -v
   python3 -m nox_shield.cli scan examples/vulnerable.py
   python3 -m nox_shield.cli scan examples/safe.py
   ```
5. Open a pull request describing what changed and why. Keep the change small and focused.

## Reporting a security issue in nox-shield itself

Do not open a public issue for a vulnerability in this tool. Open a
private report instead, and we will fix it before disclosing it.
