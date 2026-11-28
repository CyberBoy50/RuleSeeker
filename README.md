# RuleSeeker

A security rules-engine CLI in Python. Define rules in YAML (id, pattern,
severity, message, fix hint) and scan files or directories for violations.
Ships with a built-in ruleset covering exposed secrets, hardcoded
credentials, weak crypto and debug mode.

> **AUTHORIZED USE ONLY** — only scan systems you own or have written
> permission to test. Do not use RuleSeeker on code, servers or accounts
> that are not yours without explicit written authorization.

## Install

```bash
pip install -r requirements.txt
```

Requires Python 3.9+ and PyYAML.

## Usage

```bash
# Scan a file or directory (text output)
python ruleseker.py path/to/code

# JSON output
python ruleseker.py path/to/code --format json

# CI mode — exit code 2 when any High or Critical finding exists
python ruleseker.py path/to/code --ci

# Only report High and above
python ruleseker.py path/to/code --severity-min High

# Write a starter rules file, then edit it
python ruleseker.py --init
python ruleseker.py --init my-rules.yaml

# List the built-in rules
python ruleseker.py --rules

# Scan with extra rules (merged over the built-ins; same id overrides)
python ruleseker.py path/to/code --rules-file my-rules.yaml
```

Exit codes: `0` = scan completed (or no High findings in `--ci` mode),
`1` = usage / I/O / rules error, `2` = `--ci` mode with High or
Critical findings.

## Custom rules

```yaml
rules:
  - id: CUSTOM-001
    pattern: "TODO.*password"
    severity: Low
    message: "Possible password left in a TODO comment."
    fix: "Remove the TODO or move the credential to a secrets manager."
```

Each rule needs `id`, `pattern` (regex), `severity` (`Critical`, `High`,
`Medium` or `Low`), `message` and `fix`. Run `python ruleseker.py --init`
to generate a starter file.

## Built-in rules

| ID | Severity | What it finds |
|----|----------|---------------|
| RS-001 | Critical | Stripe secret key (`sk_live_` / `sk_test_`) |
| RS-002 | Critical | AWS access key ID (`AKIA...`) |
| RS-003 | High | AWS secret access key assignment |
| RS-004 | High | Generic API key / token hardcoded |
| RS-005 | High | Hardcoded password |
| RS-006 | Medium | MD5 used (`hashlib.md5`) |
| RS-007 | Medium | SHA-1 used (`hashlib.sha1`) |
| RS-008 | High | DES cipher |
| RS-009 | Medium | Debug mode enabled (`DEBUG = True`, `debug=True`) |
| RS-010 | High | Hardcoded secret / private key value |
| RS-011 | High | Hardcoded bearer token |
| RS-012 | Critical | Private key block (`-----BEGIN ... PRIVATE KEY-----`) |

## Example

```bash
$ python ruleseker.py fixtures/vulnerable.py
RuleSeeker 1.0.0 — scanned 1 file(s), 14 finding(s)

fixtures/vulnerable.py:9 [Critical] RS-001: Stripe secret key exposed in code.
    fix: Revoke the key in the Stripe dashboard and move it to a secrets manager or environment variable.
...

$ python ruleseker.py fixtures/clean.py
RuleSeeker 1.0.0 — scanned 1 file(s), 0 finding(s)
No findings.
```

The `fixtures/` directory holds a deliberately vulnerable demo file (all
secrets in it are obvious placeholders made only of the letter `A`, for
example `sk_live_AAAAAAAAAAAAAAAA`) and a clean file that should
report zero findings.

## Notes

- Binary files, files over 10 MB, and `.git`, `__pycache__`,
  `node_modules`, `.venv` and similar directories are skipped.
- Scanning this repository itself will flag `rules/builtin.yaml` and the
  docs — they *describe* secret patterns, they do not contain secrets.
  That is expected scanner behaviour.

## Tests

```bash
python -m unittest test_ruleseker -v
```

96 tests, all passing.

## License

MIT — see `LICENSE`.
