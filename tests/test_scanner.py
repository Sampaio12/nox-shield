"""Tests for nox-shield — stdlib unittest only, no pytest needed.

Run:  python3 -m unittest discover -s tests -v
"""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from nox_shield.report import to_json, to_markdown
from nox_shield.scanner import RULES, scan_text
from nox_shield.validator import validate


def ids(findings):
    return {f.rule_id for f in findings}


class TestRuleCount(unittest.TestCase):
    def test_at_least_15_rules(self):
        self.assertGreaterEqual(len(RULES), 15)
        self.assertEqual(len({r.id for r in RULES}), len(RULES))  # unique ids
        for r in RULES:
            self.assertIn(r.severity, ("critical", "high", "medium", "low"))
            self.assertTrue(r.description and r.fix)


class TestScannerRules(unittest.TestCase):
    CASES = {
        "SEC001": 'API_KEY = "sk-live-1234567890"',
        "SEC002": 'key = "AKIAIOSFODNN7EXAMPLE"',
        "SEC003": 'cursor.execute(f"SELECT * FROM users WHERE id = \'{x}\'")',
        "SEC004": 'html = mark_safe("<b>" + name + "</b>")',
        "SEC005": 'os.system("ls " + user_input)',
        "SEC006": 'open(request.args["file"])',
        "SEC007": 'pickle.loads(data)',
        "SEC008": 'hashlib.md5(data).hexdigest()',
        "SEC009": 'token = random.choice(chars)  # token for password reset',
        "SEC010": 'eval(user_code)',
        "SEC011": 'requests.get(url, verify=False)',
        "SEC012": 'app.run(debug=True)',
        "SEC013": 'CORS(app, origins="*")',
        "SEC014": 'JWT_SECRET = "super-secret-signing-key"',
        "SEC015": 'requests.get("http://example.com/api")',
        "SEC016": 'ssl._create_unverified_context()',
        "SEC017": 'print(f"password is {password}")',
        "SEC018": 'DB = "postgres://admin:hunter2@db.example.com/app"',
    }

    def test_each_rule_fires(self):
        for rule_id, code in self.CASES.items():
            with self.subTest(rule=rule_id):
                self.assertIn(rule_id, ids(scan_text(code)))

    def test_comments_are_ignored(self):
        findings = scan_text('# API_KEY = "sk-live-1234567890"')
        self.assertEqual(findings, [])

    def test_clean_code_is_clean(self):
        code = 'import os\nkey = os.environ["API_KEY"]\n'
        self.assertEqual(scan_text(code), [])


class TestValidator(unittest.TestCase):
    def test_placeholder_secret_is_discarded(self):
        findings = scan_text('API_KEY = "your-api-key-here"')
        confirmed, discarded = validate(findings)
        self.assertEqual(confirmed, [])
        self.assertEqual([f.rule_id for f in discarded], ["SEC001"])

    def test_real_secret_is_confirmed(self):
        findings = scan_text('API_KEY = "sk-live-abcdef123456"')
        confirmed, discarded = validate(findings)
        self.assertEqual([f.rule_id for f in confirmed], ["SEC001"])
        self.assertEqual(discarded, [])

    def test_md5_non_security_use_is_discarded(self):
        findings = scan_text('hashlib.md5(data, usedforsecurity=False).hexdigest()')
        confirmed, discarded = validate(findings)
        self.assertEqual(confirmed, [])
        self.assertTrue(discarded[0].discard_reason)

    def test_comment_does_not_suppress_a_finding(self):
        for code in ('eval(x)  # nosec', 'eval(x)  # noqa'):
            with self.subTest(code=code):
                confirmed, discarded = validate(scan_text(code))
                self.assertEqual(len(confirmed), 1)
                self.assertEqual(discarded, [])

    def test_example_comment_does_not_hide_real_secret(self):
        confirmed, discarded = validate(scan_text('API_KEY = "sk-live-abcdef123456"  # example'))
        self.assertEqual(len(confirmed), 1)
        self.assertEqual(discarded, [])

    def test_only_exact_loopback_http_is_discarded(self):
        local = validate(scan_text('requests.get("http://localhost:5000/api")'))[0]
        deceptive = validate(scan_text('requests.get("http://localhost.evil.example/api")'))[0]
        self.assertEqual(local, [])
        self.assertEqual(len(deceptive), 1)

    def test_debug_comment_does_not_suppress_hardcoded_debug(self):
        confirmed, discarded = validate(scan_text('app.run(debug=True)  # controlled by environ'))
        self.assertEqual(len(confirmed), 1)
        self.assertEqual(discarded, [])


class TestExamples(unittest.TestCase):
    def test_vulnerable_has_many_confirmed(self):
        from nox_shield.scanner import scan_file
        findings = scan_file(Path(__file__).resolve().parents[1] / "examples" / "vulnerable.py")
        confirmed, _ = validate(findings)
        self.assertGreaterEqual(len(confirmed), 10)
        self.assertIn("SEC001", ids(confirmed))
        self.assertIn("SEC010", ids(confirmed))

    def test_safe_has_zero_confirmed(self):
        from nox_shield.scanner import scan_file
        findings = scan_file(Path(__file__).resolve().parents[1] / "examples" / "safe.py")
        confirmed, _ = validate(findings)
        self.assertEqual(confirmed, [], [f"{f.rule_id}:{f.code}" for f in confirmed])



class TestScannerBoundaries(unittest.TestCase):
    def test_scan_file_refuses_symlink(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "outside.py"
            target.write_text('API_KEY = "sk-live-secret-value"', encoding="utf-8")
            link = root / "linked.py"
            link.symlink_to(target)
            from nox_shield.scanner import scan_file
            with self.assertRaises(ValueError):
                scan_file(link)

    def test_directory_scan_skips_symlinked_sources(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "project"
            root.mkdir()
            outside = Path(tmp) / "outside.py"
            outside.write_text('API_KEY = "sk-live-secret-value"', encoding="utf-8")
            (root / "linked.py").symlink_to(outside)
            (root / "safe.py").write_text("print('safe')", encoding="utf-8")
            from nox_shield.scanner import scan_path
            self.assertEqual(scan_path(root), [])

    def test_oversized_file_is_rejected(self):
        import tempfile
        from nox_shield.scanner import MAX_FILE_BYTES, scan_file
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "huge.py"
            path.write_text("x" * (MAX_FILE_BYTES + 1), encoding="utf-8")
            with self.assertRaises(ValueError):
                scan_file(path)


class TestReport(unittest.TestCase):
    def test_markdown_and_json(self):
        findings = scan_text('API_KEY = "sk-live-abcdef123456"')
        validate(findings)
        md = to_markdown(findings, "test.py")
        self.assertIn("SEC001", md)
        self.assertIn("nox-shield", md)
        data = __import__("json").loads(to_json(findings, "test.py"))
        self.assertEqual(data["summary"]["confirmed"], 1)
        self.assertEqual(data["findings"][0]["rule_id"], "SEC001")
        self.assertNotIn("sk-live-abcdef123456", md)
        self.assertNotIn("sk-live-abcdef123456", json.dumps(data))
        self.assertIn("[REDACTED", md)

    def test_cli_min_severity_cannot_bypass_fail_on(self):
        import tempfile
        from nox_shield.cli import main
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "vulnerable.py"
            source.write_text('requests.get(url, verify=False)', encoding="utf-8")
            result = main([
                "scan", str(source), "--min-severity", "critical", "--fail-on", "high"
            ])
            self.assertEqual(result, 1)

    def test_report_writer_refuses_symlink_destination(self):
        import tempfile
        from nox_shield.cli import main
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "safe.py"
            source.write_text("print('safe')", encoding="utf-8")
            target = root / "keep.txt"
            target.write_text("do not overwrite", encoding="utf-8")
            report = root / "nox-shield-report.md"
            report.symlink_to(target)
            result = main(["scan", str(source), "--format", "md", "--output", tmp])
            self.assertEqual(result, 2)
            self.assertEqual(target.read_text(encoding="utf-8"), "do not overwrite")


if __name__ == "__main__":
    unittest.main()
