"""Tests for nox-shield — stdlib unittest only, no pytest needed.

Run:  python3 -m unittest discover -s tests -v
"""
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

    def test_md5_checksum_is_discarded(self):
        findings = scan_text('hashlib.md5(data).hexdigest()  # checksum')
        confirmed, _ = validate(findings)
        self.assertEqual(confirmed, [])

    def test_nosec_is_discarded(self):
        findings = scan_text('eval(x)  # nosec')
        confirmed, discarded = validate(findings)
        self.assertEqual(confirmed, [])
        self.assertTrue(discarded[0].discard_reason)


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


if __name__ == "__main__":
    unittest.main()
