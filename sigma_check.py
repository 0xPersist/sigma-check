#!/usr/bin/env python3
"""
sigma-check | Sigma rule validator, linter, and tester
Author: 0xPersist
License: MIT
"""

import argparse
import json
import sys
import os
import re
import glob
from datetime import datetime, timezone

try:
    import yaml
except ImportError:
    print("[!] Missing dependency: pip install pyyaml")
    sys.exit(1)

try:
    from colorama import Fore, Style, init as colorama_init
    colorama_init(autoreset=True)
    COLOR = True
except ImportError:
    COLOR = False

VERSION = "1.0.0"

BANNER = r"""
  _____ ___ ____ __  __    _      ____ _   _ _____ ____ _  __
 / ____| |/ ___||  \/  |  / \    / ___| | | | ____/ ___| |/ /
 \___ \| | |  _ | |\/| | / _ \  | |   | |_| |  _|| |   | ' /
  ___) | | |_| || |  | |/ ___ \ | |___| ___ | |__| |___| . \
 |____/|_|\____||_|  |_/_/   \_\ \____|_| |_|_____\____|_|\_\
"""

BANNER_SUB = f"  v{VERSION}  |  by 0xPersist  |  Sigma rule validator, linter, and tester\n"


# ── Color helpers ──────────────────────────────────────────────────────────────

def c(text, color):
    if not COLOR:
        return text
    colors = {
        "red":     Fore.RED,
        "green":   Fore.GREEN,
        "yellow":  Fore.YELLOW,
        "cyan":    Fore.CYAN,
        "white":   Fore.WHITE,
        "magenta": Fore.MAGENTA,
        "dim":     Style.DIM,
        "bold":    Style.BRIGHT,
    }
    return f"{colors.get(color, '')}{text}{Style.RESET_ALL}"


def tag(label, color="cyan"):
    return c(f"[{label}]", color)


def section(title):
    print()
    print(c("─" * 60, "dim"))
    print(f"  {c(title, 'bold')}")
    print(c("─" * 60, "dim"))


# ── Sigma schema constants ─────────────────────────────────────────────────────

REQUIRED_FIELDS    = ["title", "status", "logsource", "detection"]
RECOMMENDED_FIELDS = ["description", "author", "date", "level",
                      "tags", "references", "falsepositives", "id"]
VALID_STATUS       = {"stable", "test", "experimental", "deprecated", "unsupported"}
VALID_LEVEL        = {"critical", "high", "medium", "low", "informational"}
VALID_LOGSOURCE    = {"category", "product", "service", "definition"}
VALID_MODIFIERS    = {
    "contains", "startswith", "endswith", "re", "cidr",
    "all", "base64", "base64offset", "wide", "windash",
    "utf16le", "utf16be", "utf16", "value", "expand"
}


# ── Finding ────────────────────────────────────────────────────────────────────

class Finding:
    def __init__(self, level: str, code: str, message: str):
        self.level   = level
        self.code    = code
        self.message = message


def finding_icon(level: str) -> str:
    return {
        "error":   c("[ERR]", "red"),
        "warning": c("[WRN]", "yellow"),
        "info":    c("[INF]", "cyan"),
    }.get(level, c("[???]", "dim"))


# ── Validator ──────────────────────────────────────────────────────────────────

def validate_rule(rule: dict) -> list:
    findings = []
    def err(code, msg): findings.append(Finding("error",   code, msg))
    def wrn(code, msg): findings.append(Finding("warning", code, msg))
    def inf(code, msg): findings.append(Finding("info",    code, msg))

    # Required fields
    for field in REQUIRED_FIELDS:
        if field not in rule:
            err("E001", f"Missing required field: '{field}'")

    # Recommended fields
    for field in RECOMMENDED_FIELDS:
        if field not in rule:
            wrn("W001", f"Missing recommended field: '{field}'")

    # Title checks
    title = rule.get("title", "")
    if title:
        if len(str(title)) > 100:
            wrn("W002", f"Title too long ({len(str(title))} chars). Max recommended: 100.")
        if str(title) == str(title).lower():
            inf("I001", "Title is all lowercase. Consider using title case.")

    # Status
    status = rule.get("status", "")
    if status and str(status) not in VALID_STATUS:
        err("E002", f"Invalid status '{status}'. Valid: {', '.join(sorted(VALID_STATUS))}")

    # Level
    level = rule.get("level", "")
    if level and str(level) not in VALID_LEVEL:
        err("E003", f"Invalid level '{level}'. Valid: {', '.join(sorted(VALID_LEVEL))}")

    # ID
    rule_id = rule.get("id", "")
    if rule_id:
        if not re.match(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$',
                        str(rule_id), re.IGNORECASE):
            wrn("W003", f"Rule ID '{rule_id}' is not a valid UUID.")

    # Date
    date_val = rule.get("date", "")
    if date_val:
        if not re.match(r'^\d{4}[/\-]\d{2}[/\-]\d{2}$', str(date_val)):
            wrn("W004", f"Date '{date_val}' should be YYYY/MM/DD or YYYY-MM-DD format.")

    # Logsource
    logsource = rule.get("logsource", {})
    if logsource is not None:
        if not isinstance(logsource, dict):
            err("E004", "Logsource must be a mapping.")
        else:
            for key in logsource:
                if key not in VALID_LOGSOURCE:
                    wrn("W005", f"Unexpected logsource key: '{key}'")
            if not any(k in logsource for k in ("category", "product", "service")):
                wrn("W006", "Logsource should define at least one of: category, product, service")

    # Detection
    detection = rule.get("detection", {})
    if not isinstance(detection, dict):
        err("E005", "Detection block must be a mapping.")
        return findings

    if "condition" not in detection:
        err("E006", "Detection block is missing 'condition'.")
    else:
        condition  = str(detection["condition"])
        sel_names  = {k for k in detection if k != "condition"}
        reserved   = {"and", "or", "not", "all", "of", "them", "any", "1"}
        for token in re.findall(r'\b([a-zA-Z_][a-zA-Z0-9_]*)\b', condition):
            if token in reserved or token.isdigit():
                continue
            if not (token in sel_names or
                    any(k.startswith(token.rstrip("*")) for k in sel_names) or
                    any(re.fullmatch(token.replace("*", ".*"), k) for k in sel_names)):
                wrn("W007", f"Condition token '{token}' does not match any defined selection.")

    # Selections
    for sel_name, sel_val in detection.items():
        if sel_name == "condition":
            continue
        if sel_val is None:
            err("E007", f"Selection '{sel_name}' is null/empty.")
            continue
        if isinstance(sel_val, list):
            for item in sel_val:
                if item in ("*", "?"):
                    wrn("W008", f"Selection '{sel_name}' contains bare wildcard '{item}' which matches everything.")
        elif isinstance(sel_val, dict):
            for field_expr, field_val in sel_val.items():
                if "|" in field_expr:
                    for mod in field_expr.split("|")[1:]:
                        if mod.lower() not in VALID_MODIFIERS:
                            wrn("W010", f"Unknown modifier '|{mod}' on field '{field_expr.split('|')[0]}' in '{sel_name}'.")
                if field_val in ("*", "?"):
                    wrn("W009", f"Field '{field_expr}' in '{sel_name}' uses bare wildcard matching any value.")

    # Tags
    tags = rule.get("tags", [])
    if tags and isinstance(tags, list):
        for t in tags:
            if not isinstance(t, str):
                wrn("W011", f"Tag value '{t}' is not a string.")
            elif not re.match(r'^[a-z0-9._\-]+\.[a-z0-9._\-]+', str(t)):
                inf("I002", f"Tag '{t}' does not follow namespace.value format (e.g. attack.t1059).")

    # References
    for ref in rule.get("references", []) or []:
        if not str(ref).startswith(("http://", "https://")):
            inf("I003", f"Reference '{str(ref)[:60]}' does not look like a URL.")

    return findings


# ── Log line tester ────────────────────────────────────────────────────────────

def match_value(pattern, log_val: str, modifiers: list) -> bool:
    if not isinstance(log_val, str):
        log_val = str(log_val)

    def check_one(p) -> bool:
        p = str(p)
        if "contains"   in modifiers: return p.lower() in log_val.lower()
        if "startswith" in modifiers: return log_val.lower().startswith(p.lower())
        if "endswith"   in modifiers: return log_val.lower().endswith(p.lower())
        if "re"         in modifiers:
            try: return bool(re.search(p, log_val, re.IGNORECASE))
            except re.error: return False
        pat = re.escape(p).replace(r"\*", ".*").replace(r"\?", ".")
        return bool(re.fullmatch(pat, log_val, re.IGNORECASE))

    if isinstance(pattern, list):
        return all(check_one(v) for v in pattern) if "all" in modifiers else any(check_one(v) for v in pattern)
    return check_one(pattern)


def get_field(log: dict, field: str):
    v = log.get(field)
    if v is not None:
        return v
    for k, val in log.items():
        if k.lower() == field.lower():
            return val
    return None


def match_selection(selection, log: dict) -> bool:
    if isinstance(selection, list):
        for item in selection:
            if not any(isinstance(v, str) and str(item).lower() in v.lower() for v in log.values()):
                return False
        return True
    if not isinstance(selection, dict):
        return False
    for field_expr, field_val in selection.items():
        parts     = field_expr.split("|")
        modifiers = [m.lower() for m in parts[1:]]
        log_val   = get_field(log, parts[0])
        if log_val is None:
            return False
        if not match_value(field_val, log_val, modifiers):
            return False
    return True


def evaluate_condition(condition: str, detection: dict, log: dict) -> tuple:
    condition  = condition.strip()
    selections = {k: v for k, v in detection.items() if k != "condition"}

    def eval_sel(name: str) -> bool:
        if name == "them":
            return all(match_selection(v, log) for v in selections.values())
        if "*" in name:
            pat  = name.replace("*", ".*")
            keys = [k for k in selections if re.fullmatch(pat, k)]
            return all(match_selection(selections[k], log) for k in keys) if keys else False
        sel = selections.get(name)
        return match_selection(sel, log) if sel is not None else False

    tokens = condition.split()

    # all of X / 1 of X / any of X
    if len(tokens) >= 3 and tokens[0] in ("all", "1", "any") and tokens[1] == "of":
        target  = tokens[2]
        keys    = list(selections) if target == "them" else [
            k for k in selections if re.fullmatch(target.replace("*", ".*"), k)
        ]
        results = {k: match_selection(selections[k], log) for k in keys}
        matched = (all if tokens[0] == "all" else any)(results.values()) if results else False
        return matched, ", ".join(f"{k}={'yes' if v else 'no'}" for k, v in results.items())

    # and/or chains with inline not
    if "and" in tokens or "or" in tokens:
        use_and  = "and" in tokens
        operands = []
        i = 0
        while i < len(tokens):
            tok = tokens[i]
            if tok in ("and", "or"):
                i += 1; continue
            if tok == "not" and i + 1 < len(tokens):
                operands.append((True, tokens[i + 1])); i += 2; continue
            operands.append((False, tok)); i += 1

        results = {}
        for negate, name in operands:
            val = eval_sel(name)
            results[f"not {name}" if negate else name] = (not val) if negate else val

        matched = (all if use_and else any)(results.values())
        return matched, ", ".join(f"{k}={'yes' if v else 'no'}" for k, v in results.items())

    # not X
    if len(tokens) == 2 and tokens[0] == "not":
        val = not eval_sel(tokens[1])
        return val, f"not {tokens[1]}={'yes' if val else 'no'}"

    # single
    if len(tokens) == 1:
        val = eval_sel(tokens[0])
        return val, f"{tokens[0]}={'yes' if val else 'no'}"

    return False, "condition too complex for lightweight tester"


def test_rule_against_log(rule: dict, log: dict) -> dict:
    detection = rule.get("detection", {})
    condition = str(detection.get("condition", ""))
    if not condition:
        return {"matched": False, "error": "No condition found in rule"}

    matched, detail = evaluate_condition(condition, detection, log)
    sel_results = {k: match_selection(v, log) for k, v in detection.items() if k != "condition"}

    return {
        "matched":        matched,
        "condition":      condition,
        "detail":         detail,
        "selection_hits": sel_results,
    }


# ── File I/O ───────────────────────────────────────────────────────────────────

def load_rule(path: str) -> tuple:
    try:
        with open(path, "r", encoding="utf-8") as f:
            rule = yaml.safe_load(f)
        if not isinstance(rule, dict):
            return None, "File did not parse as a YAML mapping"
        return rule, None
    except yaml.YAMLError as e:
        return None, f"YAML parse error: {e}"
    except FileNotFoundError:
        return None, f"File not found: {path}"
    except Exception as e:
        return None, str(e)


def load_log_line(path: str) -> tuple:
    try:
        with open(path, "r", encoding="utf-8") as f:
            log = json.loads(f.read().strip())
        if not isinstance(log, dict):
            return None, "Log file must contain a single JSON object"
        return log, None
    except json.JSONDecodeError as e:
        return None, f"JSON parse error: {e}"
    except FileNotFoundError:
        return None, f"File not found: {path}"
    except Exception as e:
        return None, str(e)


def collect_rules(path: str) -> list:
    if os.path.isfile(path):
        return [path]
    if os.path.isdir(path):
        files = []
        for ext in ("*.yml", "*.yaml"):
            files.extend(glob.glob(os.path.join(path, "**", ext), recursive=True))
        return sorted(files)
    print(c(f"[!] Path not found: {path}", "red"))
    sys.exit(1)


# ── Rendering ──────────────────────────────────────────────────────────────────

def level_color(level: str) -> str:
    return {"critical": "red", "high": "red", "medium": "yellow",
            "low": "green", "informational": "cyan"}.get(str(level).lower(), "white")


def render_rule_result(path: str, rule: dict, findings: list, test_result: dict = None):
    title   = str(rule.get("title", os.path.basename(path)))
    status  = str(rule.get("status", "N/A"))
    level   = str(rule.get("level",  "N/A"))
    rule_id = str(rule.get("id", ""))

    errors   = [f for f in findings if f.level == "error"]
    warnings = [f for f in findings if f.level == "warning"]
    infos    = [f for f in findings if f.level == "info"]

    if errors:
        verdict_str = c("FAIL", "red")
    elif warnings:
        verdict_str = c("WARN", "yellow")
    else:
        verdict_str = c("PASS", "green")

    print()
    print(c("╔" + "═" * 62 + "╗", "dim"))
    print(c("║", "dim") + f"  {c(title[:56], 'cyan'):<64}" + c("║", "dim"))
    print(c("║", "dim") + f"  {c(os.path.basename(path), 'dim'):<64}" + c("║", "dim"))
    print(c("╠" + "═" * 62 + "╣", "dim"))
    print(c("║", "dim") +
          f"  Status: {c(status, 'white')}   Level: {c(level, level_color(level))}   "
          f"Result: {verdict_str}                       " + c("║", "dim"))
    if rule_id:
        print(c("║", "dim") + f"  ID: {c(rule_id[:57], 'dim'):<64}" + c("║", "dim"))

    e_str = c(f"{len(errors)}E", "red")    if errors   else c("0E", "dim")
    w_str = c(f"{len(warnings)}W", "yellow") if warnings else c("0W", "dim")
    i_str = c(f"{len(infos)}I", "cyan")    if infos    else c("0I", "dim")
    print(c("║", "dim") + f"  Findings: {e_str}  {w_str}  {i_str}"
          + " " * 46 + c("║", "dim"))
    print(c("╚" + "═" * 62 + "╝", "dim"))

    if findings:
        print()
        for f in findings:
            print(f"  {finding_icon(f.level)} {c(f.code, 'dim')}  {f.message}")

    if test_result:
        print()
        print(f"  {tag('Log Test', 'yellow')}")
        if "error" in test_result:
            print(f"    {c('Error: ' + test_result['error'], 'red')}")
        else:
            matched   = test_result.get("matched", False)
            match_str = c("MATCH", "red") if matched else c("NO MATCH", "green")
            print(f"    Result    : {match_str}")
            print(f"    Condition : {c(test_result.get('condition', ''), 'white')}")
            print(f"    Detail    : {test_result.get('detail', '')}")
            for sel, hit in test_result.get("selection_hits", {}).items():
                hit_str = c("hit", "red") if hit else c("miss", "dim")
                print(f"    {c('>', 'dim')} {sel}: {hit_str}")

    if not findings and not test_result:
        print(f"\n  {c('No issues found', 'green')}")

    print()


def render_summary(results: list):
    total   = len(results)
    passed  = sum(1 for r in results if r["verdict"] == "pass")
    warned  = sum(1 for r in results if r["verdict"] == "warn")
    failed  = sum(1 for r in results if r["verdict"] == "fail")
    errored = sum(1 for r in results if r["verdict"] == "error")

    section("Bulk Validation Summary")

    filled  = int((passed / total) * 20) if total else 0
    bar     = c("█" * filled, "green") + c("░" * (20 - filled), "dim")
    print(f"  {bar}  {c(str(passed), 'green')}/{total} rules passed\n")
    print(f"  {c('Pass', 'green')}         : {passed}")
    print(f"  {c('Warn', 'yellow')}         : {warned}")
    print(f"  {c('Fail', 'red')}         : {failed}")
    if errored:
        print(f"  {c('Parse Error', 'red')}  : {errored}")

    print()
    print(c("  " + "─" * 60, "dim"))
    print(f"  {'FILE':<36} {'ERR':<6} {'WARN':<6} RESULT")
    print(c("  " + "─" * 60, "dim"))

    # Show a path relative to the common root rather than the bare filename:
    # Sigma repositories reuse names like proc_creation_win_susp.yml across
    # category folders, and a basename alone cannot be traced back to a file.
    paths = [r["path"] for r in results]
    try:
        root = os.path.dirname(os.path.commonpath(paths)) if len(paths) > 1 else os.path.dirname(paths[0])
    except ValueError:
        root = ""

    for r in results:
        rel = os.path.relpath(r["path"], root) if root else r["path"]
        fname = rel if len(rel) <= 34 else "..." + rel[-31:]
        if r["verdict"] == "error":
            print(f"  {fname:<36} {'N/A':<6} {'N/A':<6} {c('PARSE ERR', 'red')}")
        else:
            e_s = c(str(r["errors"]),   "red")    if r["errors"]   else c("0", "dim")
            w_s = c(str(r["warnings"]), "yellow")  if r["warnings"] else c("0", "dim")
            v_s = (c("FAIL", "red") if r["verdict"] == "fail" else
                   c("WARN", "yellow") if r["verdict"] == "warn" else
                   c("PASS", "green"))
            print(f"  {fname:<36} {e_s:<6} {w_s:<6} {v_s}")

    print(c("  " + "─" * 60, "dim"))
    print()


# ── Main ───────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        prog="sigma-check",
        description="Sigma rule validator, linter, and tester",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
  sigma-check rule.yml
  sigma-check rules/
  sigma-check rule.yml --log event.json
  sigma-check rules/ --strict --json --out results.json
  sigma-check rule.yml --errors-only

check codes:
  E001-E007  Structural errors
  W001-W011  Warnings
  I001-I003  Info hints

exit codes:
  0  All rules passed (or only warnings without --strict)
  1  One or more errors found (or warnings with --strict)
        """,
    )

    parser.add_argument("path",          help="Sigma rule file or directory of rules")
    parser.add_argument("--log",         help="JSON log line to test rule against (single rule only)")
    parser.add_argument("--strict",      action="store_true",
                        help="Treat warnings as errors")
    parser.add_argument("--errors-only", action="store_true",
                        help="Show errors only, suppress warnings and info")
    parser.add_argument("--json",        action="store_true", help="Output results as JSON")
    parser.add_argument("--out",         help="Write JSON output to file")
    parser.add_argument("--no-banner",   action="store_true", help="Suppress banner")
    parser.add_argument("--version",     action="version", version=f"sigma-check {VERSION}")

    args = parser.parse_args()

    if not args.no_banner and not args.json:
        print(c(BANNER, "cyan"))
        print(c(BANNER_SUB, "dim"))

    rule_files = collect_rules(args.path)

    if not rule_files:
        print(c("[!] No .yml or .yaml files found.", "red"))
        sys.exit(1)

    log_data = None
    if args.log and len(rule_files) > 1:
        # --log tests one rule against one event. Silently dropping it left the
        # user believing the log test had run.
        print(c(f"[!] --log applies to a single rule file; {len(rule_files)} rules "
                f"matched '{args.path}'. Skipping the log test.", "yellow"),
              file=sys.stderr)
        args.log = None
    if args.log:
        log_data, log_err = load_log_line(args.log)
        if log_err:
            print(c(f"[!] Could not load log file: {log_err}", "red"))
            sys.exit(1)
        if not args.json:
            print(c(f"[*] Log loaded: {args.log}", "dim"))

    if not args.json:
        print(c(f"[*] Checking {len(rule_files)} rule{'s' if len(rule_files) != 1 else ''}...", "dim"))

    bulk_results = []
    all_output   = {}
    exit_code    = 0

    for path in rule_files:
        rule, parse_err = load_rule(path)

        if parse_err:
            if not args.json:
                print(c(f"\n[!] Parse error in {os.path.basename(path)}: {parse_err}", "red"))
            bulk_results.append({"path": path, "verdict": "error", "errors": 0, "warnings": 0})
            all_output[path] = {"error": parse_err}
            exit_code = 1
            continue

        findings = validate_rule(rule)

        if args.errors_only:
            findings = [f for f in findings if f.level == "error"]

        errors   = len([f for f in findings if f.level == "error"])
        warnings = len([f for f in findings if f.level == "warning"])

        test_result = None
        if log_data is not None and len(rule_files) == 1:
            test_result = test_rule_against_log(rule, log_data)

        if errors > 0:
            verdict = "fail"; exit_code = 1
        elif warnings > 0 and args.strict:
            verdict = "fail"; exit_code = 1
        elif warnings > 0:
            verdict = "warn"
        else:
            verdict = "pass"

        bulk_results.append({"path": path, "verdict": verdict, "errors": errors, "warnings": warnings})
        all_output[path] = {
            "title":    rule.get("title", ""),
            "status":   rule.get("status", ""),
            "level":    rule.get("level",  ""),
            "verdict":  verdict,
            "findings": [{"level": f.level, "code": f.code, "message": f.message} for f in findings],
            "test":     test_result,
        }

        if not args.json:
            render_rule_result(path, rule, findings, test_result)

    if not args.json and len(rule_files) > 1:
        render_summary(bulk_results)

    if args.json or args.out:
        output = json.dumps(all_output, indent=2)
        if args.json:
            print(output)
        if args.out:
            with open(args.out, "w") as f:
                f.write(output)
            print(c(f"\n[+] Results written to {args.out}", "green"))

    sys.exit(exit_code)


if __name__ == "__main__":
    main()
