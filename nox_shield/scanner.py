"""Scanner: regex-based detection rules for Python source code.

Every rule is a plain, inspectable regular expression — no model,
no network, no hidden behaviour. Each finding carries an id,
severity, a plain-language description and a fix suggestion.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

SEVERITIES = ("critical", "high", "medium", "low")
MAX_SOURCE_CHARS = 10 * 1024 * 1024
MAX_FILE_BYTES = 10 * 1024 * 1024
MAX_TOTAL_BYTES = 100 * 1024 * 1024
MAX_FILES = 10_000
SKIP_DIRS = {".venv", "venv", "__pycache__", ".git", "node_modules"}


@dataclass(frozen=True)
class Rule:
    id: str
    severity: str
    title: str
    pattern: str
    description: str
    fix: str
    _regex: re.Pattern = field(init=False, repr=False, compare=False)

    def __post_init__(self):
        object.__setattr__(self, "_regex", re.compile(self.pattern))


RULES = [
    Rule("SEC001", "critical",
         "Hardcoded secret / password / API key",
         r"""(?i)\b(password|passwd|secret|api[_-]?key|access[_-]?token)\b\s*=\s*['"][^'"]{4,}['"]""",
         "A secret is written directly in the source code. Anyone with the code has the credential.",
         "Move the secret to an environment variable or a secret manager and never commit it."),
    Rule("SEC002", "critical",
         "AWS access key in code",
         r"AKIA[0-9A-Z]{16}",
         "An AWS access key id appears in the source. It can be used to access cloud resources.",
         "Revoke the key in the AWS console, rotate it, and store the new one outside the repo."),
    Rule("SEC003", "high",
         "Possible SQL injection (string-built query)",
         r"""(?i)\b(execute|executemany|query)\s*\(\s*(f['"]|['"].*\+|.*%\s*\w+|.*\.format\()""",
         "A SQL query is built by concatenating or formatting user data into the string.",
         "Use parameterised queries (placeholders) and never interpolate values into SQL."),
    Rule("SEC004", "high",
         "Possible XSS (unescaped user data in HTML)",
         r"""(?i)(mark_safe\s*\(|innerHTML\s*=|render.*f['"]<[^'"]*\{)""",
         "User-controlled data is rendered as HTML without escaping.",
         "Escape output by default; only mark content safe after explicit sanitisation."),
    Rule("SEC005", "critical",
         "Command injection (os.system / shell=True)",
         r"""(?i)(os\.system\s*\(|os\.popen\s*\(|subprocess\.(?:call|run|Popen)\s*\([^)]*shell\s*=\s*True)""",
         "A shell command is executed, possibly with user-controlled input.",
         "Avoid the shell: pass arguments as a list, and never build shell strings from input."),
    Rule("SEC006", "high",
         "Path traversal (user input in a file path)",
         r"""(?i)\bopen\s*\(\s*[^)]*(?:request\.|input\s*\(|sys\.argv|os\.environ|f['"])""",
         "A file path is built from user-controlled input, which may escape the intended folder.",
         "Validate and normalise the path, resolve it against a base directory and reject '..'."),
    Rule("SEC007", "critical",
         "Unsafe deserialisation (pickle / yaml.load)",
         r"""\b(?:pickle\.loads?|marshal\.loads?|yaml\.load\s*\(\s*[^,)]*\))""",
         "Deserialising untrusted data with pickle/marshal or yaml.load can execute arbitrary code.",
         "Use a safe format (JSON) or yaml.safe_load; never unpickle untrusted data."),
    Rule("SEC008", "medium",
         "Weak hash (MD5 / SHA1)",
         r"""\bhashlib\.(?:md5|sha1)\s*\(""",
         "MD5 and SHA1 are broken for security purposes (collisions are practical).",
         "Use SHA-256 or stronger; for passwords use bcrypt/argon2/scrypt, not a plain hash."),
    Rule("SEC009", "medium",
         "Weak randomness for a security value (random module)",
         r"""(?i)\brandom\.(?:random|randint|choice|choices)\s*\(.*(?:token|password|secret|key|otp|nonce)""",
         "The `random` module is not cryptographically secure; tokens built with it are predictable.",
         "Use the `secrets` module for tokens, passwords and one-time codes."),
    Rule("SEC010", "critical",
         "Dynamic code execution (eval / exec)",
         r"""\b(?:eval|exec)\s*\(""",
         "eval()/exec() run arbitrary code from a string — a classic injection point.",
         "Remove eval/exec; parse data with ast.literal_eval or a proper parser instead."),
    Rule("SEC011", "high",
         "TLS verification disabled (verify=False)",
         r"""(?i)verify\s*=\s*False""",
         "Certificate verification is disabled, so the connection can be intercepted (MITM).",
         "Keep verification on; fix the certificate problem instead of disabling the check."),
    Rule("SEC012", "medium",
         "Debug mode enabled in production (Flask debug=True)",
         r"""(?i)debug\s*=\s*True""",
         "Debug mode can expose an interactive debugger and stack traces to attackers.",
         "Never enable debug in production; gate it behind an environment flag, off by default."),
    Rule("SEC013", "high",
         "CORS wide open (origins='*')",
         r"""(?i)(?:CORS\s*\([^)]*origins\s*=\s*['"]\*['"]|Access-Control-Allow-Origin['"]\s*:\s*['"]\*['"])""",
         "Any website may call the API from a browser, including a malicious one.",
         "Allow only the exact trusted origins your app needs."),
    Rule("SEC014", "high",
         "Hardcoded JWT / session secret",
         r"""(?i)\b(?:jwt[_-]?secret|secret[_-]?key|session[_-]?secret)\b\s*=\s*['"][^'"]{4,}['"]""",
         "The key that signs sessions/tokens is in the code; anyone can forge a session.",
         "Load it from the environment or a secret manager and rotate it."),
    Rule("SEC015", "high",
         "Insecure HTTP URL (no TLS)",
         r"""(?i)\b(?:requests\.(?:get|post)|urllib\.request\.urlopen)\s*\(\s*['"]http://""",
         "Data is fetched over plain HTTP and can be read or modified in transit.",
         "Use https:// URLs only."),
    Rule("SEC016", "high",
         "Unverified SSL context created",
         r"""ssl\._create_unverified_context\s*\(""",
         "The SSL context skips certificate verification entirely.",
         "Use the default verified context; do not create unverified ones."),
    Rule("SEC017", "medium",
         "Sensitive data in a log / print",
         r"""(?i)\b(?:print|logging\.(?:info|debug|warning|error))\s*\([^)]*(?:password|secret|api[_-]?key|token)""",
         "Credentials may end up in logs, which are often stored and shared more widely.",
         "Never log secrets; log only that an operation happened, with values redacted."),
    Rule("SEC018", "low",
         "Hardcoded password in a URL / connection string",
         r"""(?i)['"][a-z]+://[^'":\s]+:[^'"/\s]+@""",
         "A password embedded in a URL/connection string is easily leaked (logs, errors, history).",
         "Build the connection string from environment variables at runtime."),
]

_RULES_BY_ID = {r.id: r for r in RULES}


@dataclass
class Finding:
    rule_id: str
    severity: str
    title: str
    file: str
    line: int
    code: str
    description: str
    fix: str
    status: str = "confirmed"  # confirmed | discarded
    discard_reason: str = ""


def _is_comment_only(line: str) -> bool:
    return line.strip().startswith("#")


def scan_text(source: str, filename: str = "<string>") -> list[Finding]:
    if not isinstance(source, str):
        raise TypeError("source must be a string")
    if len(source) > MAX_SOURCE_CHARS:
        raise ValueError(f"source exceeds {MAX_SOURCE_CHARS} characters")
    findings: list[Finding] = []
    for lineno, line in enumerate(source.splitlines(), start=1):
        if _is_comment_only(line):
            continue
        for rule in RULES:
            if rule._regex.search(line):
                findings.append(Finding(
                    rule_id=rule.id, severity=rule.severity, title=rule.title,
                    file=filename, line=lineno, code=line.strip(),
                    description=rule.description, fix=rule.fix,
                ))
    return findings


def scan_file(path: str | Path) -> list[Finding]:
    p = Path(path)
    if p.is_symlink():
        raise ValueError(f"Refusing to follow symlink source: {p}")
    if not p.is_file():
        raise FileNotFoundError(f"Not a regular Python source file: {p}")
    size = p.stat().st_size
    if size > MAX_FILE_BYTES:
        raise ValueError(f"Source file exceeds {MAX_FILE_BYTES} bytes: {p}")
    try:
        source = p.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise OSError(f"Cannot read {p}: {exc}") from exc
    return scan_text(source, filename=str(p))


def scan_path(path: str | Path) -> list[Finding]:
    p = Path(path)
    if p.is_symlink():
        raise ValueError(f"Refusing to scan a symlink target: {p}")
    if p.is_file():
        return scan_file(p)
    if not p.is_dir():
        raise FileNotFoundError(f"No file or directory found at {p}")

    findings: list[Finding] = []
    file_count = 0
    total_bytes = 0
    for root, dirs, filenames in os.walk(p, followlinks=False):
        root_path = Path(root)
        dirs[:] = [
            name for name in dirs
            if name not in SKIP_DIRS and not (root_path / name).is_symlink()
        ]
        for name in sorted(filenames):
            if not name.endswith(".py"):
                continue
            candidate = root_path / name
            if candidate.is_symlink() or not candidate.is_file():
                continue
            file_count += 1
            if file_count > MAX_FILES:
                raise ValueError(f"Project exceeds {MAX_FILES} Python files.")
            size = candidate.stat().st_size
            if size > MAX_FILE_BYTES:
                raise ValueError(f"Source file exceeds {MAX_FILE_BYTES} bytes: {candidate}")
            total_bytes += size
            if total_bytes > MAX_TOTAL_BYTES:
                raise ValueError(f"Project source exceeds {MAX_TOTAL_BYTES} bytes.")
            findings.extend(scan_file(candidate))
    if file_count == 0:
        raise FileNotFoundError(f"No Python file found at {p}")
    return findings
