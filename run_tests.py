#!/usr/bin/env python3
"""
sigma-check regression suite.

The tool had no tests. Every documented check code and every documented
log-matching behaviour is deterministic and cheap to exercise, so they are all
pinned here: a rule crafted to trigger each code, and the matching matrix
against the shipped sample event.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile

_REPO = os.path.dirname(os.path.abspath(__file__))
_TOOL = os.path.join(_REPO, "sigma_check.py")
_SAMPLES = os.path.join(_REPO, "samples")
TMP = tempfile.mkdtemp(prefix="sigma-check-tests-")

_passed = 0
_failed = 0


def check(label: str, cond: bool, detail: str = "") -> None:
    global _passed, _failed
    if cond:
        _passed += 1
        print(f"  [PASS] {label}")
    else:
        _failed += 1
        print(f"  [FAIL] {label}" + (f"  {detail}" if detail else ""))


def run(args):
    return subprocess.run([sys.executable, _TOOL] + args,
                          capture_output=True, text=True)


def write(name: str, body: str) -> str:
    path = os.path.join(TMP, name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(body)
    return path


BASE = """title: Some Rule Title
id: a8f5a2b1-4c3d-4e5f-9a0b-1c2d3e4f5a6b
status: test
level: high
description: d
author: a
date: 2026/01/01
tags:
  - attack.execution
references:
  - https://example.com
falsepositives:
  - none
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\cmd.exe'
  condition: selection
"""

CODE_CASES = {
    "E001": BASE.replace("title: Some Rule Title\n", ""),
    "E002": BASE.replace("status: test", "status: unstable"),
    "E003": BASE.replace("level: high", "level: super_high"),
    "E004": BASE.replace("logsource:\n  product: windows\n  category: process_creation",
                         "logsource: notamapping"),
    "E005": BASE.replace("detection:\n  selection:\n    Image|endswith: '\\cmd.exe'\n  condition: selection",
                         "detection: notamapping"),
    "E006": BASE.replace("  condition: selection\n", ""),
    "E007": BASE.replace("  selection:\n    Image|endswith: '\\cmd.exe'", "  selection:"),
    "W001": BASE.replace("description: d\n", ""),
    "W002": BASE.replace("title: Some Rule Title", "title: " + ("T" * 105)),
    "W003": BASE.replace("id: a8f5a2b1-4c3d-4e5f-9a0b-1c2d3e4f5a6b", "id: not-a-uuid"),
    "W004": BASE.replace("date: 2026/01/01", "date: 01-Jan-2026"),
    "W005": BASE.replace("  product: windows", "  product: windows\n  badkey: x"),
    "W006": BASE.replace("logsource:\n  product: windows\n  category: process_creation",
                         "logsource:\n  definition: something"),
    "W007": BASE.replace("  condition: selection", "  condition: selection and filter"),
    "W008": BASE.replace("    Image|endswith: '\\cmd.exe'", "    - '*'"),
    "W009": BASE.replace("    Image|endswith: '\\cmd.exe'", "    CommandLine: '*'"),
    "W010": BASE.replace("Image|endswith:", "Image|bogusmod:"),
    "W011": BASE.replace("  - attack.execution", "  - 12345"),
    "I001": BASE.replace("title: Some Rule Title", "title: some rule title"),
    "I002": BASE.replace("  - attack.execution", "  - noNamespace"),
    "I003": BASE.replace("  - https://example.com", "  - not a url at all"),
}

LOG_EVENT = {"Image": "C:\\Windows\\System32\\cmd.exe",
             "CommandLine": "cmd.exe /c whoami",
             "User": "DOMAIN\\user",
             "EventID": "4688"}

HDR = BASE.split("detection:")[0] + "detection:\n"

MATCH_CASES = [
    ("exact match",     "  selection:\n    EventID: '4688'\n  condition: selection", True),
    ("exact non-match", "  selection:\n    EventID: '9999'\n  condition: selection", False),
    ("contains",        "  selection:\n    CommandLine|contains: whoami\n  condition: selection", True),
    ("startswith",      "  selection:\n    CommandLine|startswith: 'cmd.exe'\n  condition: selection", True),
    ("endswith",        "  selection:\n    Image|endswith: 'cmd.exe'\n  condition: selection", True),
    ("regex",           "  selection:\n    CommandLine|re: 'who.mi'\n  condition: selection", True),
    ("implicit and",    "  selection:\n    EventID: '4688'\n    CommandLine|contains: whoami\n  condition: selection", True),
    ("or",              "  a:\n    EventID: '0000'\n  b:\n    EventID: '4688'\n  condition: a or b", True),
    ("not",             "  selection:\n    EventID: '4688'\n  filter:\n    User|contains: nobody\n  condition: selection and not filter", True),
    ("all of",          "  sel1:\n    EventID: '4688'\n  sel2:\n    CommandLine|contains: whoami\n  condition: all of sel*", True),
    ("1 of",            "  sel1:\n    EventID: '0000'\n  sel2:\n    CommandLine|contains: whoami\n  condition: 1 of sel*", True),
]


def main() -> int:
    print("T1: every documented check code fires")
    for code, body in CODE_CASES.items():
        path = write(f"codes/{code}.yml", body)
        out = run([path, "--no-banner"]).stdout
        found = set(re.findall(r"\b([EWI]\d{3})\b", out))
        check(f"{code} fires", code in found, f"reported {sorted(found) or 'nothing'}")

    print("T2: shipped samples behave as documented")
    valid = os.path.join(_SAMPLES, "rules", "valid_rule.yml")
    bad = os.path.join(_SAMPLES, "rules", "bad_rule.yml")
    r = run([valid, "--no-banner"])
    check("valid_rule passes with no findings", r.returncode == 0 and "0E" in r.stdout and "0W" in r.stdout)
    r = run([bad, "--no-banner"])
    check("bad_rule reports errors and warnings", r.returncode == 1 and "2E" in r.stdout)

    print("T3: log matching")
    ev = write("event.json", json.dumps(LOG_EVENT))
    for name, det, expect in MATCH_CASES:
        path = write("match.yml", HDR + det + "\n")
        out = run([path, "--log", ev, "--no-banner"]).stdout
        fired = "MATCH" in out.upper() and "NO MATCH" not in out.upper()
        check(f"{name} -> {'match' if expect else 'no match'}", fired == expect)

    print("T4: exit codes")
    check("valid rule exits 0", run([valid, "--no-banner"]).returncode == 0)
    check("errors exit 1", run([bad, "--no-banner"]).returncode == 1)
    warn_only = write("warnonly.yml", BASE.replace("description: d\n", ""))
    check("warnings alone exit 0", run([warn_only, "--no-banner"]).returncode == 0)
    check("warnings with --strict exit 1", run([warn_only, "--strict", "--no-banner"]).returncode == 1)
    broken = write("broken.yml", "title: [unclosed\n")
    r = run([broken, "--no-banner"])
    check("malformed YAML exits 1 with no traceback",
          r.returncode == 1 and "Traceback" not in r.stderr)
    r = run([os.path.join(TMP, "nope.yml"), "--no-banner"])
    check("missing file exits 1 with no traceback",
          r.returncode == 1 and "Traceback" not in r.stderr)

    print("T5: --errors-only suppresses warnings and info")
    out = run([bad, "--errors-only", "--no-banner"]).stdout
    check("no [WRN] or [INF] lines", "[WRN]" not in out and "[INF]" not in out)
    check("[ERR] lines still shown", "[ERR]" in out)

    print("T6: bulk mode, recursion and the summary table")
    write("bulk/top.yml", BASE)
    write("bulk/nested/bad.yml", CODE_CASES["E002"])
    out = run([os.path.join(TMP, "bulk"), "--no-banner"]).stdout
    check("recursive discovery finds the nested rule", "bad.yml" in out)
    check("progress bar rendered", "█" in out or "░" in out)

    print("T7: SC-002 — summary shows paths, not bare filenames")
    write("dup/x/r.yml", BASE)
    write("dup/y/r.yml", CODE_CASES["E002"])
    out = run([os.path.join(TMP, "dup"), "--no-banner"]).stdout
    check("identically-named rules are distinguishable",
          "x/r.yml" in out and "y/r.yml" in out,
          "summary still prints bare basenames")

    print("T8: SC-001 — --log with a directory warns instead of being ignored")
    r = run([os.path.join(TMP, "bulk"), "--log", ev, "--no-banner"])
    check("warning emitted on stderr", "--log applies to a single rule" in r.stderr)
    check("bulk validation still runs", "top.yml" in r.stdout)
    r = run([valid, "--log", ev, "--no-banner"])
    check("single rule + --log still performs the log test", "Log Test" in r.stdout)

    print("T9: --json stays machine-readable")
    r = run([os.path.join(TMP, "bulk"), "--json", "--no-banner"])
    try:
        json.loads(r.stdout)
        ok = True
    except json.JSONDecodeError:
        ok = False
    check("bulk --json parses", ok)

    print(f"\nRESULTS: {_passed} passed, {_failed} failed")
    return 1 if _failed else 0


if __name__ == "__main__":
    sys.exit(main())
