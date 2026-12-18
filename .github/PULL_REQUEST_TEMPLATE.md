## What changed

<!-- One or two sentences. Link the issue if there is one. -->

## Type of change

- [ ] New / changed rule (`scanner.py`)
- [ ] Validator change (`validator.py`)
- [ ] Bug fix
- [ ] Documentation
- [ ] Tests only

## Tests run

```bash
python3 -m unittest discover -s tests -v
python3 -m nox_shield.cli scan examples/vulnerable.py
python3 -m nox_shield.cli scan examples/safe.py
```

<!-- Paste the suite result and confirm: findings on vulnerable.py,
     clean on safe.py. -->

## Checklist

- [ ] I created a branch from `main` (D4 workflow — no direct pushes to `main`)
- [ ] Full test suite passes
- [ ] New/changed rules have tests, **including the false-positive case the validator discards**
- [ ] Every rule has an id, severity, plain-language description and fix guidance
- [ ] Zero dependencies, fully offline, no network calls or telemetry added
- [ ] No auto-fix behaviour — the tool reports, a human decides
- [ ] Examples/tests contain fake credentials only
