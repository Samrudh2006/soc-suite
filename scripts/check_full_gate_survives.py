#!/usr/bin/env python3
"""Refuse a tree where the fast gate is the only thing that runs guards.

The fast gate covers 12 of soc-suite's 42 guards, and in a CI checkout five of those twelve are
skipped for missing clones. A comment at the top of the workflow says it must never be cited as a
reason to drop the full gate, and a comment can be deleted - by exactly the person who would delete
a workflow without reading another one.

So the rule is mechanical: some workflow other than fast-gate.yml must still run the full gate
(scripts/check_all.py), and the fast gate must not be the only workflow that touches guards. If
someone removes the job, this fails instead of the fleet quietly shrinking to 7 guards.

    python3 scripts/check_full_gate_survives.py
    python3 scripts/check_full_gate_survives.py --self-test   # prove it fails when the job goes
"""
from __future__ import annotations

import argparse
import glob
import os
import re
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORKFLOWS = os.path.join(ROOT, ".github", "workflows")
FAST = "fast-gate.yml"


def problems(directory: str) -> list:
    """What is wrong with this set of workflows, in the order a reader needs it."""
    found = []
    if not os.path.isdir(directory):
        return ["there is no .github/workflows directory, so nothing runs guards at all"]
    files = sorted(glob.glob(os.path.join(directory, "*.yml")) +
                   glob.glob(os.path.join(directory, "*.yaml")))
    if not files:
        return ["there are no workflows, so nothing runs guards at all"]
    full = []
    for path in files:
        try:
            with open(path, encoding="utf-8") as handle:
                text = handle.read()
        except OSError:
            continue
        if re.search(r"check_all\.py", text):
            full.append(os.path.basename(path))
    others = [name for name in full if name != FAST]
    if not others:
        found.append(
            "no workflow other than %s runs the full gate (scripts/check_all.py); the fast gate "
            "covers a subset and skipping guards must never be the whole of what CI runs" % FAST)
    if not full:
        found.append("no workflow runs scripts/check_all.py at all")
    return found


def self_test() -> int:
    """Plant the fault: a tree whose only workflow is the fast gate."""
    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        workflows = os.path.join(tmp, ".github", "workflows")
        os.makedirs(workflows)
        with open(os.path.join(workflows, FAST), "w", encoding="utf-8") as handle:
            handle.write("name: fast gate\njobs:\n  f:\n    steps:\n      - run: python3 scripts/fast_gate.py\n")
        got = problems(workflows)
        if not any("no workflow other than" in problem for problem in got):
            print("self-test FAILED: a tree with only the fast gate was not refused")
            failures += 1
        else:
            print("self-test ok      a tree with only the fast gate is refused")
        with open(os.path.join(workflows, "tests.yml"), "w", encoding="utf-8") as handle:
            handle.write("name: tests\njobs:\n  t:\n    steps:\n      - run: python3 scripts/check_all.py\n")
        got = problems(workflows)
        if got:
            print("self-test FAILED: a tree with the full gate was refused: %s" % got[0])
            failures += 1
        else:
            print("self-test ok      a tree with the full gate passes")
    return 1 if failures else 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--workflows", default=WORKFLOWS)
    parser.add_argument("--self-test", action="store_true", help="prove it fails when the job goes")
    args = parser.parse_args(argv)
    if args.self_test:
        return self_test()
    found = problems(args.workflows)
    if not found:
        names = sorted(os.path.basename(p) for p in glob.glob(os.path.join(args.workflows, "*.yml")))
        print("ok      the full gate still runs: %d workflow(s) checked, the fast gate is not the "
              "only one" % len(names))
        return 0
    for problem in found:
        print("FAIL " + problem)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
