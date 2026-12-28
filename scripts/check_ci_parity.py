#!/usr/bin/env python3
"""Fail when CI runs a check that the local runner never runs.

The bug this exists for: scripts/check_all.py enumerated guards by filename -
every check_*.py, every render_*.py that answers --check - while the workflows
also ran build_console.py --check, build_docs.py --check, build_coverage.py
--check, build_readme_assets.py --check, build_reports.py --check and
sync_figures.py --check. Six checks CI ran were never enumerated locally, so a
local run printed "all guards pass" and meant twenty-one of twenty-seven. That is
worse than a skip: a skip appears in the output, a check that was never
enumerated does not.

So this reads the workflows, takes every `python scripts/<x>.py` invocation that
is a check (it carries --check, or its name starts with check_), and requires
check_all.guards() to cover it. A check that genuinely cannot run locally has to
be declared in scripts/check_all.json under ci_parity_exceptions with a reason,
and the declaration is itself checked for staleness: the moment the check does
run locally, the declaration is a lie and this fails.

    python3 scripts/check_ci_parity.py            # fail on anything unaccounted
    python3 scripts/check_ci_parity.py --json     # the same, as data
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import check_all  # noqa: E402  - the runner is the thing being compared

ROOT = check_all.ROOT
CONFIG = os.path.join(ROOT, "scripts", "check_all.json")
INVOCATION = re.compile(r"python3?\s+(scripts/([A-Za-z0-9_]+)\.py)([^\n\"']*)")


def ci_checks() -> dict:
    """Every check the workflows run, mapped to where it was found."""
    found: dict = {}
    for path in sorted(glob.glob(os.path.join(ROOT, ".github", "workflows", "*.y*ml"))):
        with open(path, encoding="utf-8", errors="replace") as handle:
            for line in handle:
                for match in INVOCATION.finditer(line):
                    script, name, rest = match.group(1), match.group(2), match.group(3)
                    if "--check" in rest or name.startswith("check_"):
                        found.setdefault(name, set()).add(os.path.basename(path))
    return {name: sorted(where) for name, where in found.items()}


def local_checks() -> set:
    return {os.path.basename(path)[:-3] for path, _ in check_all.guards()}


def exceptions() -> dict:
    try:
        with open(CONFIG, encoding="utf-8") as handle:
            declared = json.load(handle).get("ci_parity_exceptions") or {}
    except (OSError, ValueError):
        return {}
    return declared


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    ci = ci_checks()
    local = local_checks()
    declared = exceptions()

    unaccounted = sorted(name for name in ci if name not in local and name not in declared)
    stale = sorted(name for name in declared if name in local)
    thin = sorted(name for name, why in declared.items() if len(str(why).strip()) < 20)

    report = {
        "ci_checks": len(ci),
        "covered_locally": len([n for n in ci if n in local]),
        "declared": len([n for n in ci if n in declared and n not in local]),
        "unaccounted": unaccounted,
        "stale_declarations": stale,
        "declarations_without_a_reason": thin,
    }
    if args.json:
        print(json.dumps(report, indent=1))
    else:
        print("CI runs %d check(s); the local runner covers %d; %d declared with a reason"
              % (report["ci_checks"], report["covered_locally"], report["declared"]))
        for name in unaccounted:
            print("UNACCOUNTED %s  (run by %s, not by scripts/check_all.py and not declared)"
                  % (name, ", ".join(ci[name])), file=sys.stderr)
        for name in stale:
            print("STALE %s  is declared as unable to run locally, but the runner runs it now"
                  % name, file=sys.stderr)
        for name in thin:
            print("THIN %s  is declared without a reason; a declaration that does not say "
                  "what is missing is the same as none" % name, file=sys.stderr)
    return 1 if (unaccounted or stale or thin) else 0


if __name__ == "__main__":
    raise SystemExit(main())
