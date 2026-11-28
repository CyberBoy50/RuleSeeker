#!/usr/bin/env python3
"""RuleSeeker — a security rules-engine CLI.

Define rules in YAML (id, pattern, severity, message, fix) and scan files
or directories for violations. Ships with a built-in ruleset covering
exposed secrets, hardcoded credentials, weak crypto and debug mode.

AUTHORIZED USE ONLY — only scan systems you own or have written
permission to test.

Usage:
    python ruleseker.py [path] [--rules-file FILE] [--format text|json] [--ci]
    python ruleseker.py --init [FILE]      write a starter rules file
    python ruleseker.py --rules            list the built-in rules

Exit codes: 0 = scan completed (or no High findings in --ci mode),
            1 = usage / I/O / rules error,
            2 = --ci mode and at least one High or Critical finding.
"""

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None

__version__ = "1.0.0"

SEVERITIES = ("Critical", "High", "Medium", "Low")
SEVERITY_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}
EXCLUDED_DIRS = {
    ".git", "__pycache__", "node_modules", ".venv", "venv",
    ".tox", "dist", "build", ".idea", ".svn", ".eggs",
}
MAX_FILE_BYTES = 10 * 1024 * 1024  # skip files larger than 10 MB


class RuleError(Exception):
    """Raised when a rules file is missing, malformed or invalid."""


@dataclass
class Rule:
    """One detection rule."""

    id: str
    pattern: str
    severity: str
    message: str
    fix: str = ""
    category: str = "general"
    compiled: object = field(default=None, repr=False)

    def compile(self):
        """Compile the rule's regex; raises RuleError on a bad pattern."""
        try:
            self.compiled = re.compile(self.pattern)
        except re.error as exc:
            raise RuleError(f"rule {self.id}: invalid regex: {exc}") from exc
        return self


@dataclass
class Finding:
    """One rule violation found in a file."""

    rule_id: str
    severity: str
    message: str
    fix: str
    file: str
    line: int
    column: int
    match: str

    def to_dict(self):
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "message": self.message,
            "fix": self.fix,
            "file": self.file,
            "line": self.line,
            "column": self.column,
            "match": self.match,
        }


BUILTIN_RULES_YAML = r'''# RuleSeeker built-in ruleset.
# Each rule: id, pattern (regex), severity, message, fix.
# Severity must be one of: Critical, High, Medium, Low.
rules:
  - id: RS-001
    pattern: 'sk_(live|test)_[0-9a-zA-Z]{16,}'
    severity: Critical
    message: "Stripe secret key exposed in code."
    fix: "Revoke the key in the Stripe dashboard and move it to a secrets manager or environment variable."
    category: secrets
  - id: RS-002
    pattern: 'AKIA[0-9A-Z]{16}'
    severity: Critical
    message: "AWS access key ID exposed in code."
    fix: "Deactivate the key in AWS IAM and move it to a secrets manager or environment variable."
    category: secrets
  - id: RS-003
    pattern: '(?i)aws_secret_access_key\s*[:=]\s*[''"][0-9a-zA-Z/+]{40}[''"]'
    severity: High
    message: "AWS secret access key assigned in code."
    fix: "Deactivate the key in AWS IAM and load it from a secrets manager or environment variable."
    category: secrets
  - id: RS-004
    pattern: '(?i)(api[_-]?key|api[_-]?token|access[_-]?token)\s*[:=]\s*[''"][^''"]{8,}[''"]'
    severity: High
    message: "Generic API key or token hardcoded in code."
    fix: "Move the key to a secrets manager or environment variable."
    category: secrets
  - id: RS-005
    pattern: '(?i)(password|passwd|pwd)\s*[:=]\s*[''"][^''"]{4,}[''"]'
    severity: High
    message: "Hardcoded password in code."
    fix: "Remove the password and load it from a secrets manager or environment variable."
    category: secrets
  - id: RS-006
    pattern: 'hashlib\.md5\s*\('
    severity: Medium
    message: "MD5 used — unsuitable for password hashing."
    fix: "Use bcrypt, scrypt or Argon2 for passwords; SHA-256 or better for checksums."
    category: crypto
  - id: RS-007
    pattern: 'hashlib\.sha1\s*\('
    severity: Medium
    message: "SHA-1 used — unsuitable for password hashing."
    fix: "Use bcrypt, scrypt or Argon2 for passwords; SHA-256 or better for checksums."
    category: crypto
  - id: RS-008
    pattern: '(?i)\bDES\b'
    severity: High
    message: "DES encryption is broken and must not be used."
    fix: "Use AES-256-GCM instead."
    category: crypto
  - id: RS-009
    pattern: '(?i)(DEBUG\s*=\s*True|debug\s*=\s*True|debug\s*:\s*true)'
    severity: Medium
    message: "Debug mode enabled — may leak stack traces and internals."
    fix: "Set debug off in production configuration."
    category: config
  - id: RS-010
    pattern: '(?i)(secret|private[_-]?key)\s*[:=]\s*[''"][^''"]{8,}[''"]'
    severity: High
    message: "Hardcoded secret or private key value in code."
    fix: "Move the value to a secrets manager or environment variable."
    category: secrets
  - id: RS-011
    pattern: '(?i)Authorization[''"]?\s*[:=]\s*[''"]Bearer\s+[A-Za-z0-9._-]{10,}'
    severity: High
    message: "Hardcoded bearer token in code."
    fix: "Obtain tokens at runtime (login flow or secrets manager) instead of hardcoding them."
    category: secrets
  - id: RS-012
    pattern: '-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----'
    severity: Critical
    message: "Private key block committed in code."
    fix: "Remove the key, rotate it, and store keys outside the repository."
    category: secrets
'''

STARTER_RULES_YAML = """# RuleSeeker starter rules — copy to rules.yaml and add your own.
# Each rule needs: id, pattern (regex), severity, message, fix.
# Severity must be one of: Critical, High, Medium, Low.
rules:
  - id: CUSTOM-001
    pattern: "TODO.*password"
    severity: Low
    message: "Possible password left in a TODO comment."
    fix: "Remove the TODO or move the credential to a secrets manager."
  - id: CUSTOM-002
    pattern: "internal\\\\.example\\\\.com"
    severity: Medium
    message: "Internal hostname found in code."
    fix: "Move hostnames to configuration."
"""


def _require_yaml():
    if yaml is None:
        raise RuleError(
            "PyYAML is required (pip install pyyaml). "
            "See requirements.txt."
        )


def _normalize_severity(value):
    """Normalize a severity string; raises RuleError when unknown."""
    if not isinstance(value, str):
        raise RuleError(f"severity must be a string, got {value!r}")
    normalized = value.strip().capitalize()
    if normalized not in SEVERITIES:
        raise RuleError(
            f"unknown severity {value!r}; must be one of {', '.join(SEVERITIES)}"
        )
    return normalized


def parse_rules(data):
    """Validate parsed YAML data and return a list of Rule objects."""
    if isinstance(data, dict):
        raw_rules = data.get("rules")
        if raw_rules is None:
            raise RuleError("rules file must contain a top-level 'rules' list")
    elif isinstance(data, list):
        raw_rules = data
    else:
        raise RuleError("rules file must be a mapping with 'rules' or a list")
    if not isinstance(raw_rules, list):
        raise RuleError("'rules' must be a list")

    rules = []
    seen = set()
    for index, raw in enumerate(raw_rules):
        if not isinstance(raw, dict):
            raise RuleError(f"rule #{index + 1} must be a mapping")
        rule_id = raw.get("id")
        pattern = raw.get("pattern")
        severity = raw.get("severity")
        message = raw.get("message")
        if not rule_id or not isinstance(rule_id, str):
            raise RuleError(f"rule #{index + 1} is missing a string 'id'")
        if rule_id in seen:
            raise RuleError(f"duplicate rule id {rule_id!r}")
        seen.add(rule_id)
        if not pattern or not isinstance(pattern, str):
            raise RuleError(f"rule {rule_id}: missing a string 'pattern'")
        if severity is None:
            raise RuleError(f"rule {rule_id}: missing 'severity'")
        if not message or not isinstance(message, str):
            raise RuleError(f"rule {rule_id}: missing a string 'message'")
        fix = raw.get("fix", "")
        if fix is None:
            fix = ""
        if not isinstance(fix, str):
            raise RuleError(f"rule {rule_id}: 'fix' must be a string")
        category = raw.get("category", "general")
        if not isinstance(category, str):
            raise RuleError(f"rule {rule_id}: 'category' must be a string")
        rule = Rule(
            id=rule_id,
            pattern=pattern,
            severity=_normalize_severity(severity),
            message=message,
            fix=fix,
            category=category,
        )
        rule.compile()
        rules.append(rule)
    return rules


def load_rules_from_yaml(text):
    """Parse rules from a YAML string."""
    _require_yaml()
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise RuleError(f"invalid YAML: {exc}") from exc
    if data is None:
        raise RuleError("rules file is empty")
    return parse_rules(data)


def load_rules_file(path):
    """Load rules from a YAML file on disk."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise RuleError(f"cannot read rules file {path}: {exc}") from exc
    return load_rules_from_yaml(text)


def builtin_rules():
    """Return the built-in ruleset."""
    return load_rules_from_yaml(BUILTIN_RULES_YAML)


def builtin_rules_path():
    """Path of the shipped rules/builtin.yaml next to this script."""
    return Path(__file__).resolve().parent / "rules" / "builtin.yaml"


def load_builtin_rules_file():
    """Load the shipped rules/builtin.yaml (same content as built in)."""
    return load_rules_file(builtin_rules_path())


def merge_rules(base, extra):
    """Merge extra rules over base; a matching id replaces the base rule."""
    merged = {rule.id: rule for rule in base}
    for rule in extra:
        merged[rule.id] = rule
    order = [rule.id for rule in base]
    for rule in extra:
        if rule.id not in order:
            order.append(rule.id)
    return [merged[rule_id] for rule_id in order]


def _is_binary(path):
    try:
        with open(path, "rb") as handle:
            chunk = handle.read(8192)
    except OSError:
        return True
    return b"\x00" in chunk


def scan_file(path, rules):
    """Scan one file; returns a list of Finding objects."""
    path = Path(path)
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise RuleError(f"cannot read {path}: {exc}") from exc
    if size > MAX_FILE_BYTES:
        return []
    if _is_binary(path):
        return []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise RuleError(f"cannot read {path}: {exc}") from exc

    findings = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for rule in rules:
            match = rule.compiled.search(line)
            if match:
                findings.append(
                    Finding(
                        rule_id=rule.id,
                        severity=rule.severity,
                        message=rule.message,
                        fix=rule.fix,
                        file=str(path),
                        line=lineno,
                        column=match.start() + 1,
                        match=match.group(0)[:80],
                    )
                )
    return findings


def scan_path(path, rules, min_severity=None):
    """Scan a file or directory.

    Returns (findings, files_scanned). Raises RuleError when the path
    does not exist.
    """
    path = Path(path)
    if not path.exists():
        raise RuleError(f"path does not exist: {path}")
    min_rank = SEVERITY_RANK[min_severity] if min_severity else 0

    findings = []
    files_scanned = 0
    targets = []
    if path.is_file():
        targets = [path]
    else:
        for root, dirs, files in os.walk(path):
            dirs[:] = sorted(d for d in dirs if d not in EXCLUDED_DIRS)
            for name in sorted(files):
                targets.append(Path(root) / name)
    for target in targets:
        file_findings = scan_file(target, rules)
        files_scanned += 1
        findings.extend(file_findings)
    if min_rank:
        findings = [
            f for f in findings if SEVERITY_RANK[f.severity] >= min_rank
        ]
    return findings, files_scanned


def summarize(findings):
    """Count findings by severity."""
    summary = {level: 0 for level in SEVERITIES}
    for finding in findings:
        summary[finding.severity] += 1
    summary["total"] = len(findings)
    return summary


def format_text(findings, files_scanned):
    """Render findings as human-readable text."""
    lines = [f"RuleSeeker {__version__} — scanned {files_scanned} file(s), "
             f"{len(findings)} finding(s)"]
    if not findings:
        lines.append("No findings.")
        return "\n".join(lines) + "\n"
    lines.append("")
    for finding in findings:
        lines.append(
            f"{finding.file}:{finding.line} [{finding.severity}] "
            f"{finding.rule_id}: {finding.message}"
        )
        if finding.fix:
            lines.append(f"    fix: {finding.fix}")
    summary = summarize(findings)
    lines.append("")
    lines.append(
        "Summary: "
        + ", ".join(f"{level}={summary[level]}" for level in SEVERITIES)
    )
    return "\n".join(lines) + "\n"


def format_json(findings, files_scanned):
    """Render findings as JSON."""
    return json.dumps(
        {
            "tool": "ruleseker",
            "version": __version__,
            "files_scanned": files_scanned,
            "findings": [f.to_dict() for f in findings],
            "summary": summarize(findings),
        },
        indent=2,
    ) + "\n"


def list_rules_text(rules):
    """Render the built-in rules as a text table."""
    lines = [f"RuleSeeker {__version__} — {len(rules)} built-in rule(s):", ""]
    for rule in rules:
        lines.append(f"{rule.id} [{rule.severity}] {rule.pattern}")
        lines.append(f"    {rule.message}")
    return "\n".join(lines) + "\n"


def build_parser():
    parser = argparse.ArgumentParser(
        prog="ruleseker",
        description=(
            "RuleSeeker — a security rules-engine CLI. "
            "AUTHORIZED USE ONLY: only scan systems you own or have "
            "written permission to test."
        ),
    )
    parser.add_argument(
        "path", nargs="?", default=".",
        help="file or directory to scan (default: current directory)",
    )
    parser.add_argument(
        "--init", nargs="?", const="rules.yaml", metavar="FILE",
        help="write a starter rules file (default: rules.yaml) and exit",
    )
    parser.add_argument(
        "--rules", action="store_true",
        help="list the built-in rules and exit",
    )
    parser.add_argument(
        "--rules-file", metavar="FILE",
        help="extra rules YAML file (merged over the built-in rules)",
    )
    parser.add_argument(
        "--format", choices=["text", "json"], default="text",
        help="output format (default: text)",
    )
    parser.add_argument(
        "--ci", action="store_true",
        help="exit 2 when any High or Critical finding exists",
    )
    parser.add_argument(
        "--severity-min", choices=list(SEVERITIES), default=None,
        help="only report findings at or above this severity",
    )
    parser.add_argument(
        "--force", action="store_true",
        help="with --init, overwrite an existing file",
    )
    parser.add_argument(
        "--version", action="store_true", help="print the version and exit",
    )
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.version:
        print(f"ruleseker {__version__}")
        return 0

    if args.rules:
        print(list_rules_text(builtin_rules()), end="")
        return 0

    if args.init is not None:
        target = Path(args.init)
        if target.exists() and not args.force:
            print(
                f"error: {target} already exists "
                f"(use --force to overwrite)",
                file=sys.stderr,
            )
            return 1
        try:
            target.write_text(STARTER_RULES_YAML, encoding="utf-8")
        except OSError as exc:
            print(f"error: cannot write {target}: {exc}", file=sys.stderr)
            return 1
        print(f"wrote starter rules to {target}")
        return 0

    try:
        rules = builtin_rules()
        if args.rules_file:
            rules = merge_rules(rules, load_rules_file(args.rules_file))
        findings, files_scanned = scan_path(
            args.path, rules, min_severity=args.severity_min
        )
    except RuleError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.format == "json":
        print(format_json(findings, files_scanned), end="")
    else:
        print(format_text(findings, files_scanned), end="")

    if args.ci and any(
        SEVERITY_RANK[f.severity] >= SEVERITY_RANK["High"]
        for f in findings
    ):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
