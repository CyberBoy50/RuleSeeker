#!/usr/bin/env python3
"""Tests for RuleSeeker.

All example secrets in this file are OBVIOUS PLACEHOLDERS made only of
the letter "A" (for example sk_live_AAAAAAAAAAAAAAAA). Never put
real keys in tests or fixtures.
"""

import io
import json
import os
import re
import sys
import tempfile
import unittest
from contextlib import contextmanager, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import ruleseker
from ruleseker import (
    RuleError,
    builtin_rules,
    format_json,
    format_text,
    list_rules_text,
    load_rules_file,
    load_rules_from_yaml,
    merge_rules,
    scan_file,
    scan_path,
    summarize,
)

REPO = Path(__file__).resolve().parent
FIXTURES = REPO / "fixtures"
ALL_A_STRIPE = "sk_live_" + "A" * 24
ALL_A_STRIPE_TEST = "sk_test_" + "A" * 24
ALL_A_AWS_KEY = "AKIA" + "A" * 16
ALL_A_AWS_SECRET = "A" * 40


def rule_by_id(rules, rule_id):
    for rule in rules:
        if rule.id == rule_id:
            return rule
    raise AssertionError(f"rule {rule_id} not found")


def matches(rule, text):
    return rule.compiled.search(text) is not None


@contextmanager
def chdir(path):
    old = os.getcwd()
    os.chdir(path)
    try:
        yield
    finally:
        os.chdir(old)


def run_cli(argv):
    out = io.StringIO()
    with redirect_stdout(out):
        code = ruleseker.main(argv)
    return code, out.getvalue()


class TmpDirTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, content, mode="text"):
        path = self.dir / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if mode == "bytes":
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")
        return path

    def scan_text(self, text, rules=None):
        path = self.write("sample.txt", text)
        return scan_file(path, rules or builtin_rules())


# ---------------------------------------------------------------- rule loading

class TestRuleLoading(TmpDirTestCase):
    def test_builtin_rules_count_is_12(self):
        self.assertEqual(len(builtin_rules()), 12)

    def test_builtin_rules_have_required_fields(self):
        for rule in builtin_rules():
            self.assertTrue(rule.id)
            self.assertTrue(rule.pattern)
            self.assertTrue(rule.message)
            self.assertIn(rule.severity, ruleseker.SEVERITIES)

    def test_builtin_rules_severities_valid(self):
        severities = {rule.severity for rule in builtin_rules()}
        self.assertTrue(severities <= set(ruleseker.SEVERITIES))
        self.assertIn("Critical", severities)
        self.assertIn("High", severities)
        self.assertIn("Medium", severities)

    def test_builtin_rules_patterns_compile(self):
        for rule in builtin_rules():
            self.assertIsNotNone(rule.compiled)

    def test_builtin_yaml_file_matches_embedded(self):
        from_file = ruleseker.load_builtin_rules_file()
        embedded = builtin_rules()
        self.assertEqual(len(from_file), len(embedded))
        for a, b in zip(from_file, embedded):
            self.assertEqual(a.id, b.id)
            self.assertEqual(a.pattern, b.pattern)
            self.assertEqual(a.severity, b.severity)
            self.assertEqual(a.message, b.message)
            self.assertEqual(a.fix, b.fix)

    def test_load_rules_from_yaml_string(self):
        text = """
rules:
  - id: X-001
    pattern: 'hello'
    severity: Low
    message: "Says hello."
    fix: "Say goodbye."
"""
        rules = load_rules_from_yaml(text)
        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0].id, "X-001")
        self.assertEqual(rules[0].severity, "Low")
        self.assertEqual(rules[0].fix, "Say goodbye.")

    def test_load_rules_rejects_missing_id(self):
        with self.assertRaises(RuleError):
            load_rules_from_yaml(
                "rules:\n  - pattern: 'x'\n    severity: Low\n"
                "    message: 'm'\n"
            )

    def test_load_rules_rejects_missing_pattern(self):
        with self.assertRaises(RuleError):
            load_rules_from_yaml(
                "rules:\n  - id: X-001\n    severity: Low\n"
                "    message: 'm'\n"
            )

    def test_load_rules_rejects_bad_severity(self):
        with self.assertRaises(RuleError):
            load_rules_from_yaml(
                "rules:\n  - id: X-001\n    pattern: 'x'\n"
                "    severity: Extreme\n    message: 'm'\n"
            )

    def test_load_rules_rejects_bad_regex(self):
        with self.assertRaises(RuleError):
            load_rules_from_yaml(
                "rules:\n  - id: X-001\n    pattern: '([unclosed'\n"
                "    severity: Low\n    message: 'm'\n"
            )

    def test_load_rules_rejects_duplicate_id(self):
        with self.assertRaises(RuleError):
            load_rules_from_yaml(
                "rules:\n"
                "  - id: X-001\n    pattern: 'a'\n    severity: Low\n"
                "    message: 'm'\n"
                "  - id: X-001\n    pattern: 'b'\n    severity: Low\n"
                "    message: 'm'\n"
            )

    def test_load_rules_file_missing_raises(self):
        with self.assertRaises(RuleError):
            load_rules_file(self.dir / "no-such-rules.yaml")

    def test_load_rules_accepts_bare_list(self):
        rules = load_rules_from_yaml(
            "- id: X-001\n  pattern: 'x'\n  severity: Low\n  message: 'm'\n"
        )
        self.assertEqual(len(rules), 1)

    def test_merge_rules_override_same_id(self):
        base = builtin_rules()
        extra = load_rules_from_yaml(
            "rules:\n  - id: RS-009\n    pattern: 'DEBUG = True'\n"
            "    severity: Low\n    message: 'overridden'\n"
        )
        merged = merge_rules(base, extra)
        self.assertEqual(len(merged), len(base))
        self.assertEqual(rule_by_id(merged, "RS-009").severity, "Low")
        self.assertEqual(rule_by_id(merged, "RS-009").message, "overridden")

    def test_merge_rules_adds_new_rule(self):
        base = builtin_rules()
        extra = load_rules_from_yaml(
            "rules:\n  - id: CUSTOM-999\n    pattern: 'TODO'\n"
            "    severity: Low\n    message: 'todo found'\n"
        )
        merged = merge_rules(base, extra)
        self.assertEqual(len(merged), len(base) + 1)
        self.assertEqual(rule_by_id(merged, "CUSTOM-999").pattern, "TODO")


# ------------------------------------------------------- built-in rule matching

class TestBuiltinMatching(unittest.TestCase):
    def setUp(self):
        self.rules = builtin_rules()

    def test_rs001_stripe_live_matches(self):
        self.assertTrue(
            matches(rule_by_id(self.rules, "RS-001"),
                    f'STRIPE_KEY = "{ALL_A_STRIPE}"')
        )

    def test_rs001_stripe_test_matches(self):
        self.assertTrue(
            matches(rule_by_id(self.rules, "RS-001"),
                    f'key = "{ALL_A_STRIPE_TEST}"')
        )

    def test_rs001_short_key_no_match(self):
        self.assertFalse(
            matches(rule_by_id(self.rules, "RS-001"), 'key = "sk_live_ABC"')
        )

    def test_rs001_publishable_key_no_match(self):
        self.assertFalse(
            matches(rule_by_id(self.rules, "RS-001"),
                    'key = "pk_live_AAAAAAAAAAAAAAAAAAAAAAAA"')
        )

    def test_rs002_aws_key_matches(self):
        self.assertTrue(
            matches(rule_by_id(self.rules, "RS-002"),
                    f'aws_key = "{ALL_A_AWS_KEY}"')
        )

    def test_rs002_lowercase_no_match(self):
        self.assertFalse(
            matches(rule_by_id(self.rules, "RS-002"),
                    'aws_key = "akiaAAAAAAAAAAAAAAAA"')
        )

    def test_rs003_aws_secret_matches(self):
        self.assertTrue(
            matches(rule_by_id(self.rules, "RS-003"),
                    f'aws_secret_access_key = "{ALL_A_AWS_SECRET}"')
        )

    def test_rs003_short_secret_no_match(self):
        self.assertFalse(
            matches(rule_by_id(self.rules, "RS-003"),
                    'aws_secret_access_key = "AAAAAAAAAAAAAAAA"')
        )

    def test_rs004_api_key_matches(self):
        self.assertTrue(
            matches(rule_by_id(self.rules, "RS-004"),
                    'api_key = "AAAAAAAAAAAAAAAA"')
        )

    def test_rs004_empty_value_no_match(self):
        self.assertFalse(
            matches(rule_by_id(self.rules, "RS-004"), 'api_key = ""')
        )

    def test_rs004_env_var_no_match(self):
        self.assertFalse(
            matches(rule_by_id(self.rules, "RS-004"),
                    'API_KEY = os.environ.get("API_KEY")')
        )

    def test_rs005_password_matches(self):
        self.assertTrue(
            matches(rule_by_id(self.rules, "RS-005"),
                    'password = "AAAAAAAAAAAAAAAA"')
        )

    def test_rs005_env_password_no_match(self):
        self.assertFalse(
            matches(rule_by_id(self.rules, "RS-005"),
                    'password = os.environ.get("PASSWORD")')
        )

    def test_rs006_md5_matches(self):
        self.assertTrue(
            matches(rule_by_id(self.rules, "RS-006"),
                    "hashlib.md5(data).hexdigest()")
        )

    def test_rs006_sha256_no_match(self):
        self.assertFalse(
            matches(rule_by_id(self.rules, "RS-006"),
                    "hashlib.sha256(data).hexdigest()")
        )

    def test_rs007_sha1_matches(self):
        self.assertTrue(
            matches(rule_by_id(self.rules, "RS-007"),
                    "hashlib.sha1(data).hexdigest()")
        )

    def test_rs008_des_matches(self):
        self.assertTrue(
            matches(rule_by_id(self.rules, "RS-008"),
                    "from Crypto.Cipher import DES")
        )

    def test_rs008_description_word_no_match(self):
        self.assertFalse(
            matches(rule_by_id(self.rules, "RS-008"),
                    "This description is long.")
        )

    def test_rs009_debug_true_matches(self):
        self.assertTrue(
            matches(rule_by_id(self.rules, "RS-009"), "DEBUG = True")
        )

    def test_rs009_debug_false_no_match(self):
        self.assertFalse(
            matches(rule_by_id(self.rules, "RS-009"), "DEBUG = False")
        )

    def test_rs010_secret_matches(self):
        self.assertTrue(
            matches(rule_by_id(self.rules, "RS-010"),
                    'secret = "AAAAAAAAAAAAAAAA"')
        )

    def test_rs010_short_secret_no_match(self):
        self.assertFalse(
            matches(rule_by_id(self.rules, "RS-010"), 'secret = "abc"')
        )

    def test_rs011_bearer_matches(self):
        self.assertTrue(
            matches(rule_by_id(self.rules, "RS-011"),
                    'Authorization = "Bearer AAAAAAAAAAAAAAAAAAAA"')
        )

    def test_rs011_bearer_short_no_match(self):
        self.assertFalse(
            matches(rule_by_id(self.rules, "RS-011"),
                    'Authorization = "Bearer abc"')
        )

    def test_rs012_private_key_matches(self):
        self.assertTrue(
            matches(rule_by_id(self.rules, "RS-012"),
                    "-----BEGIN RSA PRIVATE KEY-----")
        )

    def test_rs012_public_key_no_match(self):
        self.assertFalse(
            matches(rule_by_id(self.rules, "RS-012"),
                    "-----BEGIN PUBLIC KEY-----")
        )


# -------------------------------------------------------------------- scanner

class TestScanner(TmpDirTestCase):
    def test_scan_file_finds_finding_with_file_and_line(self):
        path = self.write("a.py", 'x = 1\npassword = "AAAAAAAAAAAAAAAA"\n')
        findings = scan_file(path, builtin_rules())
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "RS-005")
        self.assertEqual(findings[0].line, 2)
        self.assertEqual(findings[0].file, str(path))

    def test_scan_file_column_correct(self):
        path = self.write("a.py", f'key = "{ALL_A_STRIPE}"\n')
        findings = scan_file(path, builtin_rules())
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].column, 8)  # after 'key = "'

    def test_scan_file_clean_zero_findings(self):
        path = self.write("a.py", "import os\nprint('hello')\n")
        self.assertEqual(scan_file(path, builtin_rules()), [])

    def test_scan_file_missing_raises(self):
        with self.assertRaises(RuleError):
            scan_file(self.dir / "missing.py", builtin_rules())

    def test_scan_file_multiple_rules_same_line(self):
        path = self.write("a.py", 'password = "AAAAAAAAAAAAAAAA"\n')
        findings = scan_file(path, builtin_rules())
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("RS-005", rule_ids)

    def test_scan_dir_finds_across_files(self):
        self.write("a.py", 'password = "AAAAAAAAAAAAAAAA"\n')
        self.write("sub/b.py", f'key = "{ALL_A_STRIPE}"\n')
        findings, count = scan_path(self.dir, builtin_rules())
        self.assertEqual(count, 2)
        self.assertEqual(
            {f.rule_id for f in findings}, {"RS-005", "RS-001"}
        )

    def test_scan_dir_skips_excluded_dirs(self):
        self.write("__pycache__/a.py", 'password = "AAAAAAAAAAAAAAAA"\n')
        self.write(".git/config", 'password = "AAAAAAAAAAAAAAAA"\n')
        self.write("node_modules/x.js", 'password = "AAAAAAAAAAAAAAAA"\n')
        self.write("real.py", "print('ok')\n")
        findings, count = scan_path(self.dir, builtin_rules())
        self.assertEqual(findings, [])
        self.assertEqual(count, 1)

    def test_scan_dir_skips_binary_files(self):
        self.write("bin.dat", b"\x00\x01\x02password = \"AAAAAAAAAAAAAAAA\"\n",
                   mode="bytes")
        self.write("a.py", "print('ok')\n")
        findings, count = scan_path(self.dir, builtin_rules())
        self.assertEqual(findings, [])
        self.assertEqual(count, 2)

    def test_scan_dir_counts_files_scanned(self):
        self.write("a.py", "print(1)\n")
        self.write("b.py", "print(2)\n")
        self.write("c.txt", "hello\n")
        _, count = scan_path(self.dir, builtin_rules())
        self.assertEqual(count, 3)

    def test_scan_path_file_works(self):
        path = self.write("a.py", 'password = "AAAAAAAAAAAAAAAA"\n')
        findings, count = scan_path(path, builtin_rules())
        self.assertEqual(len(findings), 1)
        self.assertEqual(count, 1)

    def test_scan_path_missing_raises(self):
        with self.assertRaises(RuleError):
            scan_path(self.dir / "nope", builtin_rules())

    def test_scan_severity_min_filters(self):
        self.write("a.py", "hashlib.md5(b'x')\npassword = \"AAAAAAAAAAAAAAAA\"\n")
        findings, _ = scan_path(self.dir, builtin_rules(),
                                min_severity="High")
        self.assertEqual({f.rule_id for f in findings}, {"RS-005"})

    def test_scan_empty_directory(self):
        findings, count = scan_path(self.dir, builtin_rules())
        self.assertEqual(findings, [])
        self.assertEqual(count, 0)

    def test_scan_findings_sorted_by_file_then_line(self):
        self.write("b.py", 'password = "AAAAAAAAAAAAAAAA"\n')
        self.write("a.py", 'password = "AAAAAAAAAAAAAAAA"\n')
        findings, _ = scan_path(self.dir, builtin_rules())
        self.assertEqual(
            [Path(f.file).name for f in findings], ["a.py", "b.py"]
        )


# --------------------------------------------------------------------- output

class TestOutput(TmpDirTestCase):
    def _findings(self):
        path = self.write(
            "a.py",
            f'key = "{ALL_A_STRIPE}"\npassword = "AAAAAAAAAAAAAAAA"\n',
        )
        findings, count = scan_path(path, builtin_rules())
        return findings, count

    def test_text_contains_rule_id_and_severity(self):
        findings, count = self._findings()
        text = format_text(findings, count)
        self.assertIn("RS-001", text)
        self.assertIn("Critical", text)
        self.assertIn("RS-005", text)

    def test_text_contains_summary_counts(self):
        findings, count = self._findings()
        text = format_text(findings, count)
        self.assertIn("Critical=1", text)
        self.assertIn("High=1", text)

    def test_text_no_findings_message(self):
        text = format_text([], 3)
        self.assertIn("No findings.", text)
        self.assertIn("3 file(s)", text)

    def test_text_includes_fix_hint(self):
        findings, count = self._findings()
        text = format_text(findings, count)
        self.assertIn("fix:", text)
        self.assertIn("secrets manager", text)

    def test_json_parses(self):
        findings, count = self._findings()
        data = json.loads(format_json(findings, count))
        self.assertEqual(data["tool"], "ruleseker")
        self.assertEqual(data["files_scanned"], count)

    def test_json_finding_fields_complete(self):
        findings, count = self._findings()
        data = json.loads(format_json(findings, count))
        finding = data["findings"][0]
        for key in ("rule_id", "severity", "message", "fix",
                    "file", "line", "column", "match"):
            self.assertIn(key, finding)

    def test_json_summary_counts(self):
        findings, count = self._findings()
        data = json.loads(format_json(findings, count))
        self.assertEqual(data["summary"]["total"], 2)
        self.assertEqual(data["summary"]["Critical"], 1)
        self.assertEqual(data["summary"]["High"], 1)

    def test_json_empty_findings(self):
        data = json.loads(format_json([], 0))
        self.assertEqual(data["findings"], [])
        self.assertEqual(data["summary"]["total"], 0)


# ------------------------------------------------------------------------ CLI

class TestCLI(TmpDirTestCase):
    def test_cli_rules_lists_all_builtin_ids(self):
        code, out = run_cli(["--rules"])
        self.assertEqual(code, 0)
        for rule in builtin_rules():
            self.assertIn(rule.id, out)

    def test_cli_rules_output_has_patterns(self):
        _, out = run_cli(["--rules"])
        self.assertIn("sk_(live|test)", out)
        self.assertIn("AKIA", out)

    def test_cli_init_writes_file(self):
        with chdir(self.dir):
            code, out = run_cli(["--init"])
            self.assertEqual(code, 0)
            self.assertTrue((self.dir / "rules.yaml").exists())
            self.assertIn("rules.yaml", out)

    def test_cli_init_file_is_valid_yaml(self):
        with chdir(self.dir):
            run_cli(["--init"])
            rules = load_rules_file(self.dir / "rules.yaml")
            self.assertGreaterEqual(len(rules), 1)

    def test_cli_init_refuses_existing_without_force(self):
        with chdir(self.dir):
            self.write("rules.yaml", "rules: []\n")
            code, _ = run_cli(["--init"])
            self.assertEqual(code, 1)

    def test_cli_init_force_overwrites(self):
        with chdir(self.dir):
            self.write("rules.yaml", "rules: []\n")
            code, _ = run_cli(["--init", "--force"])
            self.assertEqual(code, 0)
            rules = load_rules_file(self.dir / "rules.yaml")
            self.assertGreaterEqual(len(rules), 1)

    def test_cli_scan_text_exit_0_with_findings(self):
        path = self.write("a.py", 'password = "AAAAAAAAAAAAAAAA"\n')
        code, out = run_cli([str(path)])
        self.assertEqual(code, 0)
        self.assertIn("RS-005", out)

    def test_cli_scan_ci_exit_2_with_high(self):
        path = self.write("a.py", 'password = "AAAAAAAAAAAAAAAA"\n')
        code, _ = run_cli([str(path), "--ci"])
        self.assertEqual(code, 2)

    def test_cli_scan_ci_exit_0_when_clean(self):
        path = self.write("a.py", "print('ok')\n")
        code, _ = run_cli([str(path), "--ci"])
        self.assertEqual(code, 0)

    def test_cli_scan_ci_exit_0_with_only_medium(self):
        path = self.write("a.py", "hashlib.md5(b'x')\n")
        code, _ = run_cli([str(path), "--ci"])
        self.assertEqual(code, 0)

    def test_cli_scan_json_flag_outputs_json(self):
        path = self.write("a.py", 'password = "AAAAAAAAAAAAAAAA"\n')
        code, out = run_cli([str(path), "--format", "json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["summary"]["total"], 1)

    def test_cli_scan_missing_path_exit_1(self):
        code, _ = run_cli([str(self.dir / "nope")])
        self.assertEqual(code, 1)

    def test_cli_scan_custom_rules_file_adds_rule(self):
        rules_file = self.write(
            "custom.yaml",
            "rules:\n  - id: CUSTOM-999\n    pattern: 'TODO'\n"
            "    severity: Low\n    message: 'todo found'\n",
        )
        path = self.write("a.py", "# TODO: fix later\n")
        code, out = run_cli(
            [str(path), "--rules-file", str(rules_file)]
        )
        self.assertEqual(code, 0)
        self.assertIn("CUSTOM-999", out)

    def test_cli_scan_custom_rules_file_overrides_builtin(self):
        rules_file = self.write(
            "custom.yaml",
            "rules:\n  - id: RS-009\n    pattern: 'DEBUG = True'\n"
            "    severity: Low\n    message: 'overridden'\n",
        )
        path = self.write("a.py", "DEBUG = True\n")
        code, out = run_cli(
            [str(path), "--rules-file", str(rules_file),
             "--format", "json"]
        )
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["findings"][0]["severity"], "Low")
        self.assertEqual(data["findings"][0]["message"], "overridden")

    def test_cli_scan_bad_rules_file_exit_1(self):
        rules_file = self.write("bad.yaml", "rules: [unclosed\n")
        path = self.write("a.py", "print('ok')\n")
        code, _ = run_cli(
            [str(path), "--rules-file", str(rules_file)]
        )
        self.assertEqual(code, 1)

    def test_cli_scan_severity_min_filters(self):
        path = self.write(
            "a.py", "hashlib.md5(b'x')\npassword = \"AAAAAAAAAAAAAAAA\"\n"
        )
        code, out = run_cli(
            [str(path), "--format", "json", "--severity-min", "High"]
        )
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["summary"]["total"], 1)
        self.assertEqual(data["findings"][0]["rule_id"], "RS-005")

    def test_cli_version_prints_version(self):
        code, out = run_cli(["--version"])
        self.assertEqual(code, 0)
        self.assertIn(ruleseker.__version__, out)

    def test_cli_invalid_format_exits_systemexit(self):
        with self.assertRaises(SystemExit):
            run_cli(["--format", "yaml"])


# ------------------------------------------------------------------- fixtures

class TestFixtures(unittest.TestCase):
    def test_fixture_files_exist(self):
        self.assertTrue((FIXTURES / "vulnerable.py").exists())
        self.assertTrue((FIXTURES / "clean.py").exists())

    def test_fixture_vulnerable_has_all_12_rule_ids(self):
        findings, _ = scan_path(
            FIXTURES / "vulnerable.py", builtin_rules()
        )
        found = {f.rule_id for f in findings}
        expected = {f"RS-{i:03d}" for i in range(1, 13)}
        self.assertEqual(found, expected)

    def test_fixture_vulnerable_finding_count(self):
        findings, _ = scan_path(
            FIXTURES / "vulnerable.py", builtin_rules()
        )
        self.assertEqual(len(findings), 14)

    def test_fixture_clean_zero_findings(self):
        findings, _ = scan_path(FIXTURES / "clean.py", builtin_rules())
        self.assertEqual(findings, [])


# --------------------------------------------------------- placeholder safety

class TestPlaceholderSafety(unittest.TestCase):
    """Every example secret in this repo must be an obvious placeholder."""

    def _repo_text_files(self):
        files = []
        for path in REPO.rglob("*"):
            if path.is_file() and path.suffix in {
                ".py", ".md", ".yaml", ".yml", ".txt",
            }:
                files.append(path)
        return files

    def test_no_real_stripe_keys_in_repo(self):
        pattern = re.compile(r"sk_(live|test)_[0-9a-zA-Z]{16,}")
        for path in self._repo_text_files():
            for match in pattern.finditer(path.read_text(errors="replace")):
                key = match.group(0)
                value = key.split("_", 2)[2]
                self.assertTrue(
                    set(value) == {"A"},
                    f"{path}: non-placeholder Stripe key {key!r}",
                )

    def test_no_real_aws_keys_in_repo(self):
        pattern = re.compile(r"AKIA[0-9A-Z]{16}")
        for path in self._repo_text_files():
            for match in pattern.finditer(path.read_text(errors="replace")):
                value = match.group(0)[4:]
                self.assertTrue(
                    set(value) == {"A"},
                    f"{path}: non-placeholder AWS key {match.group(0)!r}",
                )

    def test_no_real_aws_secrets_in_repo(self):
        pattern = re.compile(r"[0-9a-zA-Z/+]{40}")
        for path in self._repo_text_files():
            for match in pattern.finditer(path.read_text(errors="replace")):
                self.assertTrue(
                    set(match.group(0)) == {"A"},
                    f"{path}: non-placeholder 40-char secret",
                )

    def test_no_private_key_material_in_repo(self):
        for path in self._repo_text_files():
            for line in path.read_text(errors="replace").splitlines():
                self.assertFalse(
                    re.match(r"^MII[A-Za-z0-9+/=]{20,}$", line.strip()),
                    f"{path}: possible private key body",
                )

    def test_scanning_own_sources_only_placeholders(self):
        secret_rules = {
            "RS-001", "RS-002", "RS-003", "RS-004",
            "RS-005", "RS-010", "RS-011",
        }
        findings, _ = scan_path(REPO, builtin_rules())
        for finding in findings:
            if finding.rule_id not in secret_rules:
                continue
            quoted = re.findall(r'"([^"]+)"', finding.match)
            token = quoted[0] if quoted else finding.match
            if finding.rule_id == "RS-001":
                token = token.split("_", 2)[2]
            elif finding.rule_id == "RS-002":
                token = token[4:]
            elif finding.rule_id == "RS-011":
                token = token.split("Bearer ", 1)[-1]
            self.assertTrue(
                set(token) <= {"A"},
                f"{finding.file}:{finding.line}: non-placeholder secret",
            )


# ----------------------------------------------------------------------- misc

class TestMisc(unittest.TestCase):
    def test_version_string_format(self):
        self.assertRegex(ruleseker.__version__, r"^\d+\.\d+\.\d+$")

    def test_severity_rank_order(self):
        rank = ruleseker.SEVERITY_RANK
        self.assertTrue(
            rank["Critical"] > rank["High"] > rank["Medium"] > rank["Low"]
        )

    def test_finding_to_dict_fields(self):
        finding = ruleseker.Finding(
            rule_id="RS-001", severity="Critical", message="m",
            fix="f", file="a.py", line=1, column=1, match="x",
        )
        data = finding.to_dict()
        self.assertEqual(
            set(data),
            {"rule_id", "severity", "message", "fix",
             "file", "line", "column", "match"},
        )

    def test_long_match_truncated_to_80(self):
        path = Path(tempfile.mkdtemp()) / "a.py"
        path.write_text('api_key = "' + "A" * 100 + '"\n')
        findings = scan_file(path, builtin_rules())
        self.assertEqual(len(findings), 1)
        self.assertLessEqual(len(findings[0].match), 80)

    def test_scan_handles_non_utf8_bytes(self):
        path = Path(tempfile.mkdtemp()) / "a.py"
        path.write_bytes(b"\xff\xfe\xfd\nprint('ok')\n")
        findings = scan_file(path, builtin_rules())
        self.assertEqual(findings, [])

    def test_summarize_counts(self):
        findings = [
            ruleseker.Finding("RS-001", "Critical", "m", "f", "a", 1, 1, "x"),
            ruleseker.Finding("RS-005", "High", "m", "f", "a", 2, 1, "x"),
            ruleseker.Finding("RS-005", "High", "m", "f", "a", 3, 1, "x"),
        ]
        summary = summarize(findings)
        self.assertEqual(summary["total"], 3)
        self.assertEqual(summary["Critical"], 1)
        self.assertEqual(summary["High"], 2)
        self.assertEqual(summary["Medium"], 0)
        self.assertEqual(summary["Low"], 0)


if __name__ == "__main__":
    unittest.main()
