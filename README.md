# sigma-check

CLI tool for validating, linting, and testing Sigma detection rules. Point it at a single rule file or a folder and get instant feedback on syntax errors, missing fields, bad practices, and whether a rule fires on a sample log event.

---

## Features

- Validates all required Sigma fields and structure
- Lints for missing recommended fields
- Catches common mistakes: invalid status/level values, bare wildcards, unknown field modifiers, undefined condition references, malformed UUIDs, bad date formats
- Tests rules against a JSON log event with per-selection hit/miss output
- Bulk folder mode with recursive rule discovery and summary table (rows are listed by path relative to the scanned folder, so identically-named rules in different directories stay distinguishable)
- Color-coded output: errors in red, warnings in yellow, info in cyan
- Progress bar in bulk summary showing overall pass rate
- JSON output for CI/CD pipeline integration
- Exit code 1 on errors for use in pre-commit hooks and automation

---

## Install

```bash
git clone https://github.com/0xPersist/sigma-check.git
cd sigma-check
pip install -r requirements.txt
```

---

## Usage

```
usage: sigma-check [-h] [--log LOG] [--strict] [--errors-only]
                   [--json] [--out OUT] [--no-banner] [--version]
                   path

positional arguments:
  path           Sigma rule file or directory of rules

options:
  --log LOG      JSON log event file to test rule against (single rule only)
  --strict       Treat warnings as errors
  --errors-only  Show errors only, suppress warnings and info
  --json         Output results as JSON
  --out OUT      Write JSON output to file
  --no-banner    Suppress banner
  --version      Print version and exit
```

---

## Examples

**Validate a single rule:**
```bash
sigma-check rule.yml
```

**Validate all rules in a folder:**
```bash
sigma-check rules/
```

**Test a rule against a sample log event:**
```bash
sigma-check rule.yml --log event.json
```

**Strict mode for CI pipelines:**
```bash
sigma-check rules/ --strict
```

**Errors only, no warnings:**
```bash
sigma-check rules/ --errors-only
```

**JSON output:**
```bash
sigma-check rules/ --json --out results.json
```

**Test with included samples:**
```bash
sigma-check samples/rules/valid_rule.yml
sigma-check samples/rules/bad_rule.yml
sigma-check samples/rules/valid_rule.yml --log samples/logs/powershell_event.json
sigma-check samples/rules/
```

---

## Check Codes

**Errors (E): rule will not function correctly**

| Code | Description |
|------|-------------|
| E001 | Missing required field (title, status, logsource, detection) |
| E002 | Invalid status value |
| E003 | Invalid level value |
| E004 | Logsource is not a mapping |
| E005 | Detection is not a mapping |
| E006 | Detection missing condition |
| E007 | Selection is empty/null |

**Warnings (W): rule may behave unexpectedly**

| Code | Description |
|------|-------------|
| W001 | Missing recommended field |
| W002 | Title exceeds 100 characters |
| W003 | Rule ID is not a valid UUID |
| W004 | Date format is not YYYY/MM/DD or YYYY-MM-DD |
| W005 | Unexpected logsource key |
| W006 | Logsource missing category, product, or service |
| W007 | Condition references undefined selection |
| W008 | Selection contains bare wildcard |
| W009 | Field uses bare wildcard matching any value |
| W010 | Unknown field modifier |
| W011 | Tag value is not a string |

**Info (I): style and convention hints**

| Code | Description |
|------|-------------|
| I001 | Title is all lowercase |
| I002 | Tag does not follow namespace.value format |
| I003 | Reference does not look like a URL |

---

## Log Testing

The `--log` flag accepts a JSON file containing a single log event object. sigma-check runs the detection logic against it and reports which selections matched and whether the full condition fired.

`--log` applies to a single rule file. If the path is a directory, bulk validation runs, a warning is printed to stderr, and the log test is skipped.

This is a lightweight field-matching implementation supporting exact match, contains, startswith, endswith, regex, all-of, 1-of, and and/or/not conditions. Use it for quick sanity checks, not as a replacement for a full Sigma pipeline or backend compiler.

**Sample log format:**
```json
{
  "Image": "C:\\Windows\\System32\\cmd.exe",
  "CommandLine": "cmd.exe /c whoami",
  "User": "DOMAIN\\user",
  "EventID": "4688"
}
```

---

## CI/CD Integration

sigma-check exits with code 1 if any errors are found. Use `--strict` to also exit 1 on warnings.

**Pre-commit hook:**
```bash
#!/bin/bash
sigma-check rules/ --strict
```

**GitHub Actions:**
```yaml
- name: Validate Sigma rules
  run: python3 sigma_check.py rules/ --strict --errors-only
```

---

## Sample Files

The `samples/` directory includes:

- `samples/rules/valid_rule.yml`: a well-formed rule that passes all checks
- `samples/rules/bad_rule.yml`: a rule with intentional errors and warnings for testing
- `samples/logs/powershell_event.json`: a sample Windows process creation event

---

## Tests

```bash
python3 run_tests.py
```

49 checks: every documented check code fires on a rule built to trigger it, the full log-matching
matrix against the shipped sample event, the exit-code contract including malformed YAML and
missing files, `--errors-only` filtering, bulk recursion, and the two behaviours above. Fixtures
are generated into a temporary directory, so it can be run from anywhere.

---

## Requirements

- Python 3.8+
- `pyyaml`
- `colorama` (optional, for colored output)

---

## License

MIT. See [LICENSE](LICENSE).

---

*by [0xPersist](https://github.com/0xPersist)*
