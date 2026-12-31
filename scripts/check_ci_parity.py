#!/usr/bin/env python3
"""Fail when CI runs a check that nothing local runs.

The bug this exists for: scripts/check_all.py enumerated guards by filename -
every check_*.py, every render_*.py that answers --check - while the workflows
also ran build_console.py --check, build_docs.py --check, build_coverage.py
--check, build_readme_assets.py --check, build_reports.py --check and
sync_figures.py --check. Six checks CI ran were never enumerated locally, so a
local run printed "all guards pass" and meant twenty-one of twenty-seven. That is
worse than a skip: a skip appears in the output, a check that was never enumerated
does not.

Three places this reads less than it looks like, stated so nobody trusts it further
than it goes:

1. It reads workflows as text. A check CI starts running through a make target, a
   nested script or a composite action stays invisible until a pattern names it.
2. It imports check_all and calls guards(), so anything check_all cannot enumerate
   is invisible to it too. That coupling is the point - it compares CI against the
   runner's own view - but a guard whose filename does not match check_*.py has to
   be named in the runner or it reads as CI-only and reports a false UNACCOUNTED.
3. The invocation regex covers the directories named in DIRS. A check kept in a
   directory nobody added there is invisible; widen DIRS when a new one appears.

What counts as coverage, and why each rule is here:

* the runner itself runs it - a check_*.py, or a builder the runner names;
* a check_*.py guard runs it with --check, because the runner runs the guards;
* a test runs it with --check, because the runner runs the suite. Loghawk's lane
  found six of ten reported gaps covered exactly this way, every one invisible to
  a scan that only read filenames and globs;
* a script naming its own --check flag in its own argparse is not evidence of
  anything, so a file never counts as evidence for itself.

Anything left is either declared in scripts/check_all.json under
ci_parity_exceptions with a reason, or it fails. A declaration that goes stale -
because the check now runs locally - fails too. And a check that is only ever
invoked with a different flag (`--check-local` is not `--check`) is reported as
UNPROVEN rather than decided either way: the guard asks the lane which it is and
what would settle it, because guessing on the lane's behalf is how a waiver
becomes permanent.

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
EXECUTABLE = ("tests", "scripts")
DIRS = "scripts|bench|tools|datasets"
INVOCATION = re.compile(r"python3?\s+((?:%s)/([A-Za-z0-9_]+)\.py)([^\n\"']*)" % DIRS)
MENTION = re.compile(r"([A-Za-z0-9_]+)\.py\"?\s*,?\s*([^\n]*)")
EXEC_HINT = re.compile(r"subprocess|sys\.executable|Popen|check_output|\"python|'python")
# A file that breaks an artefact on purpose proves a check can fail; it does not
# prove the committed artefact is current. It counts as a mention, not coverage.
SUSPECT = re.compile(r"can_fail|self_test|mutation|break_")


def ci_checks() -> dict:
    """Every check the workflows run, mapped to the workflows that run it."""
    found: dict = {}
    for path in sorted(glob.glob(os.path.join(ROOT, ".github", "workflows", "*.y*ml"))):
        with open(path, encoding="utf-8", errors="replace") as handle:
            for line in handle:
                for match in INVOCATION.finditer(line):
                    name, rest = match.group(2), match.group(3)
                    if name == "check_all":
                        # The runner is not a check. A workflow that calls it runs whatever
                        # the runner enumerates, which is the local set this file already
                        # compares against, so counting it as a CI-only check reported a
                        # false UNACCOUNTED the first time a workflow called it by name
                        # (tests.yml, 2026-12-30).
                        continue
                    if "--check" in rest or name.startswith("check_"):
                        found.setdefault(name, set()).add(os.path.basename(path))
    return {name: sorted(where) for name, where in found.items()}


def local_checks() -> set:
    """Guards the runner executes itself."""
    return {os.path.basename(path)[:-3] for path, _ in check_all.guards()}


FLAG = re.compile(r"(?<![\w-])(--[A-Za-z][\w-]*)")


def ci_flags() -> dict:
    """Every flag each workflow passes to a check it runs."""
    found: dict = {}
    for path in sorted(glob.glob(os.path.join(ROOT, ".github", "workflows", "*.y*ml"))):
        with open(path, encoding="utf-8", errors="replace") as handle:
            for line in handle:
                for match in INVOCATION.finditer(line):
                    name, rest = match.group(2), match.group(3)
                    if name == "check_all":
                        continue
                    flags = set(FLAG.findall(rest))
                    if flags:
                        found.setdefault(name, set()).update(flags)
    return {name: sorted(flags) for name, flags in found.items()}


def local_flags() -> dict:
    """The flags the runner passes to each guard it runs."""
    return {os.path.basename(path)[:-3]: set(args) for path, args in check_all.guards()}


def flag_gaps(declared: dict) -> list:
    """Flags CI passes that the runner does not, and nothing explains.

    Comparing scripts and not invocations is how sync_figures --check here and
    sync_figures --check-states in the publish gate read as the same check to this
    file. On 2026-12-31 that difference let a row cite a commit whose record no
    longer stated its value: the local gate said 0 failed, the publish gate went
    red and froze the hub. A flag the runner cannot pass - because it needs the
    clones or the deployed site - is fine, but it is declared with its reason in
    check_all.json, the same shape as the exclusions.
    """
    problems = []
    local = local_flags()
    for name, flags in ci_flags().items():
        missing = sorted(flag for flag in flags if flag not in local.get(name, set()))
        allowed = declared.get(name) or {}
        for flag in missing:
            if flag in allowed:
                continue
            problems.append("%s: CI passes %s and the runner does not, and nothing declares why"
                            % (name, flag))
    return problems


def mentions() -> dict:
    """Which scripts the tests and guards run, with which flag, and where."""
    seen: dict = {}
    for folder in EXECUTABLE:
        base = os.path.join(ROOT, folder)
        if not os.path.isdir(base):
            continue
        for dirpath, _dirs, names in os.walk(base):
            for name in names:
                if not name.endswith(".py") or name.startswith("check_all"):
                    continue
                path = os.path.join(dirpath, name)
                rel = os.path.relpath(path, ROOT)
                try:
                    with open(path, encoding="utf-8", errors="replace") as handle:
                        lines = handle.read().splitlines()
                except OSError:
                    continue
                for number, line in enumerate(lines, 1):
                    for match in MENTION.finditer(line):
                        script, rest = match.group(1), match.group(2)
                        if rel == os.path.join("scripts", script + ".py"):
                            continue      # a script is not evidence for itself
                        flags = re.findall(r"--check[A-Za-z-]*", rest)
                        if not flags:
                            continue
                        seen.setdefault(script, []).append({
                            "where": "%s:%d" % (rel, number),
                            "flags": sorted(set(flags)),
                            "executes": bool(EXEC_HINT.search(line)),
                            "suspect": bool(SUSPECT.search(rel)),
                        })
    return seen


def exceptions() -> dict:
    try:
        with open(CONFIG, encoding="utf-8") as handle:
            return json.load(handle).get("ci_parity_exceptions") or {}
    except (OSError, ValueError):
        return {}


def classify(ci: dict, local: set, declared: dict, seen: dict) -> dict:
    covered_by_guard, covered_by_test, unproven = [], [], []
    for name in sorted(ci):
        if name in local or name in declared:
            continue
        uses = [u for u in seen.get(name, []) if u["executes"] and not u["suspect"]]
        plain = [u for u in uses if "--check" in u["flags"]]
        if plain:
            where = plain[0]["where"]
            if where.startswith("scripts/"):
                covered_by_guard.append(name)
            else:
                covered_by_test.append(name)
        elif seen.get(name):
            unproven.append(name)
    unaccounted = sorted(name for name in ci
                         if name not in local and name not in declared
                         and name not in covered_by_guard and name not in covered_by_test
                         and name not in unproven)
    return {"covered_by_guard": covered_by_guard, "covered_by_test": covered_by_test,
            "unproven": unproven, "unaccounted": unaccounted}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    ci = ci_checks()
    local = local_checks()
    declared = exceptions()
    seen = mentions()
    states = classify(ci, local, declared, seen)

    flags_declared = {}
    try:
        with open(CONFIG, encoding="utf-8") as handle:
            flags_declared = json.load(handle).get("flag_exceptions") or {}
    except (OSError, ValueError):
        flags_declared = {}
    stale = sorted(name for name in declared
                   if name in local or name in states["covered_by_guard"]
                   or name in states["covered_by_test"])
    thin = sorted(name for name, why in declared.items() if len(str(why).strip()) < 20)
    # A check a guard or a test runs with the same flag is covered; the flags it passes are that
    # caller's business, and demanding them of check_all.guards() would report a difference that
    # is not one. Everything else has to match the publish gate's invocation, flag for flag.
    covered = set(states["covered_by_guard"]) | set(states["covered_by_test"]) | set(declared)
    gaps = [gap for gap in flag_gaps(flags_declared)
            if gap.split(":")[0] not in covered]

    report = {
        "ci_checks": len(ci),
        "run_by_the_runner": len([n for n in ci if n in local]),
        "covered_by_a_guard": states["covered_by_guard"],
        "covered_by_a_test": states["covered_by_test"],
        "unproven": states["unproven"],
        "declared": sorted(n for n in declared if n not in stale),
        "unaccounted": states["unaccounted"],
        "stale_declarations": stale,
        "declarations_without_a_reason": thin,
    }
    if args.json:
        print(json.dumps(report, indent=1))
    else:
        print("CI runs %d check(s); the runner runs %d itself, %d through a guard, %d through a "
              "test; %d declared; %d unproven"
              % (report["ci_checks"], report["run_by_the_runner"],
                 len(report["covered_by_a_guard"]), len(report["covered_by_a_test"]),
                 len(report["declared"]), len(report["unproven"])))
        for name in report["covered_by_a_test"]:
            print("ok-by-test %s  run with --check from %s" % (name, seen[name][0]["where"]))
        for name in states["unproven"]:
            where = seen[name][0]
            print("UNPROVEN %s  invoked at %s with %s, not the --check CI runs; say whether it "
                  "is wired, or waived with the reason and what would settle it"
                  % (name, where["where"], ", ".join(where["flags"])), file=sys.stderr)
        print("%d unaccounted, %d unproven, %d declared, %d stale"
              % (len(states["unaccounted"]), len(states["unproven"]),
                 len(report["declared"]), len(stale)))
        for name in states["unaccounted"]:
            print("UNACCOUNTED %s  run by %s, not by scripts/check_all.py and not declared"
                  % (name, ", ".join(ci[name])), file=sys.stderr)
        for name in stale:
            print("STALE %s  is declared as unable to run locally, but something local runs it now"
                  % name, file=sys.stderr)
        for name in thin:
            print("THIN %s  is declared without a reason; a declaration that does not say what "
                  "is missing is the same as none" % name, file=sys.stderr)
        for gap in gaps:
            print("FLAG %s" % gap, file=sys.stderr)
        print("%d flag(s) CI passes that the runner does not, and nothing declares"
              % len(gaps), file=sys.stderr) if gaps else None
    return 1 if (states["unaccounted"] or states["unproven"] or stale or thin or gaps) else 0


if __name__ == "__main__":
    raise SystemExit(main())
