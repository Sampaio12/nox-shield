# nox-shield 🛡️

**Local, offline, defensive security audit for Python code.**
**No cloud. No API key. No code leaves your machine.**

`nox-shield` scans Python code for real security problems — hardcoded secrets, SQL injection, command injection, weak crypto, unsafe deserialisation, disabled TLS — and then runs a **second pass** that discards likely false positives, with a reason for each one. It reports; it never auto-fixes. A human reviews and approves every change.

Built by [Marcelo Sampaio](https://github.com/Sampaio12), as part of the [NOX-NEXT](https://github.com/Sampaio12) philosophy: an AI/tool may propose, analyse and prepare — it never takes a sensitive action on its own.

![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?style=flat&logo=python&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green?style=flat)
![No dependencies](https://img.shields.io/badge/Dependencies-none-blue?style=flat)
![Offline](https://img.shields.io/badge/Offline-100%25-orange?style=flat)

## Why nox-shield is different

AI writes a lot of code now — and a lot of it ships with the same classic vulnerabilities. The tools trending in late 2026 tackle this in different ways:

| Tool / approach | How it works | Trade-off |
|---|---|---|
| **nox-shield (this project)** | Local, offline regex rules + second-pass validator, Python stdlib only | No cloud, no key, no data leaves the machine; rules are plain and inspectable |
| Cloud AI code-audit skills | Send code to a model for review | Powerful, but your code leaves your machine and needs an API key |
| Local AI security agents | Run a model locally | Deep analysis, but needs a GPU / large download and is slow on a normal laptop |
| Classic SAST scanners | Large rule engines, often commercial | Thorough, but heavy to install and noisy without tuning |

`nox-shield` is a lightweight heuristic scanner with 18 inspectable regex rules. It can identify common risky patterns quickly, but it is **not a complete SAST engine**: it can miss vulnerabilities and produce false positives. A clean result is not proof that code is secure; every important finding still needs human review.

No star counts or benchmarks are claimed here — run it on your own code and judge it by its results.

## Install

No dependencies. Python 3.9+ only.

```bash
git clone https://github.com/Sampaio12/nox-shield.git
cd nox-shield
```

## Usage

```bash
# Scan a file
python3 -m nox_shield.cli scan examples/vulnerable.py

# Scan a whole project, with Markdown + JSON reports
python3 -m nox_shield.cli scan myproject/ --format both --output reports/

# Fail CI when a high-or-worse finding is confirmed
python3 -m nox_shield.cli scan . --fail-on high

# List all rules
python3 -m nox_shield.cli rules
```

## Example output

```
$ python3 -m nox_shield.cli scan examples/vulnerable.py
nox-shield — scanned examples/vulnerable.py
Findings: 23 total · 22 confirmed · 1 discarded by validator
  [CRITICAL] SEC001 examples/vulnerable.py:16 — Hardcoded secret / password / API key
  [CRITICAL] SEC001 examples/vulnerable.py:17 — Hardcoded secret / password / API key
  [CRITICAL] SEC010 examples/vulnerable.py:30 — Dynamic code execution (eval / exec)
  [HIGH]     SEC003 examples/vulnerable.py:52 — Possible SQL injection (string-built query)
  [HIGH]     SEC005 examples/vulnerable.py:43 — Command injection (os.system / shell=True)
  ...
```

> Note: scanning this repo itself will flag the intentionally vulnerable snippets in `examples/` and `tests/` — that is by design. Scan your own projects, not the test fixtures.

The Markdown report adds, for every finding, *why it matters* and *how to fix it* — and a separate section listing everything the validator discarded, with the reason.

## Rules (18)

| ID | Severity | Rule |
|---|---|---|
| SEC001 | critical | Hardcoded secret / password / API key |
| SEC002 | critical | AWS access key in code |
| SEC003 | high | SQL injection (string-built query) |
| SEC004 | high | XSS (unescaped user data in HTML) |
| SEC005 | critical | Command injection (`os.system` / `shell=True`) |
| SEC006 | high | Path traversal (user input in a file path) |
| SEC007 | critical | Unsafe deserialisation (pickle / `yaml.load`) |
| SEC008 | medium | Weak hash (MD5 / SHA1) |
| SEC009 | medium | Weak randomness for a security value |
| SEC010 | critical | Dynamic code execution (`eval` / `exec`) |
| SEC011 | high | TLS verification disabled (`verify=False`) |
| SEC012 | medium | Debug mode enabled (`debug=True`) |
| SEC013 | high | CORS wide open (`origins="*"`) |
| SEC014 | high | Hardcoded JWT / session secret |
| SEC015 | high | Insecure HTTP URL (no TLS) |
| SEC016 | high | Unverified SSL context |
| SEC017 | medium | Sensitive data in a log / print |
| SEC018 | low | Hardcoded password in a URL / connection string |

## The validator (second pass)

A scanner that cries wolf is worse than no scanner. The validator re-reads each finding in context and discards it — with a reason — when it is clearly not a real risk, for example:

- a secret that is obviously a placeholder (`your-api-key-here`)
- MD5 explicitly called with `usedforsecurity=False`
- `random` findings located in a test/example fixture (production code remains in scope)
- plain HTTP only when the parsed host is exactly `localhost`, `127.0.0.1` or `::1`

The validator does **not** trust `# nosec` or `# noqa` comments, does not suppress hardcoded debug flags based on nearby comments, and does not treat the word `example` elsewhere on a line as proof that a secret is fake.

Discarded findings are still listed in the report, so a human can double-check them. The validator never deletes code.

## Security & privacy

- **100% local and offline.** The scanner reads files on your machine and writes a report. It makes no network request, needs no API key and sends nothing anywhere.
- Source scanning rejects symlinked source files, caps each file at 10 MiB, caps a project at 10,000 Python files / 100 MiB, and skips virtualenv, VCS and dependency directories.
- Markdown/JSON reports redact source lines associated with likely secrets, passwords, AWS keys, sensitive logging and credential-bearing URLs. Report files are written atomically and symlink destinations are rejected.
- `--min-severity` filters what is displayed/reported; it cannot hide a finding from the independent `--fail-on` CI gate.
- **No telemetry, no tracking, no cookies** — there is no server side at all.
- **Defensive only.** This tool finds vulnerabilities so a human can fix them. It contains no exploit code and must not be used against systems you do not own or do not have explicit authorisation to test.
- **No real secrets in this repo.** The examples use fake placeholders only. If you ever find a real credential in a commit, revoke it immediately.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

Tests cover every rule, the validator's false-positive cases, both example files (vulnerable must flag, safe must not), and the Markdown/JSON reports. Python stdlib only — no pytest needed.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Defensive contributions only, local-first, no real secrets.

## License

MIT — see [LICENSE](LICENSE). Copyright © 2026 Marcelo Sampaio.

---

*Português: veja [README-pt.md](README-pt.md).*
