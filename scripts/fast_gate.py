#!/usr/bin/env python3
"""Run the declared fast guards, inside a budget, and never call itself the gate.

The full gate in this repository is 42 guards and 54 seconds, and one guard is 72 percent of it:
check_served_records, which reads the deployed records and is slow because it is doing real work.
A lane cannot run that before every push, so lanes either skip the gate or push and wait for CI.

This is the thing a lane runs instead, and it is not a smaller version of the gate. A guard is in
the fast set because it catches a mistake a lane is likely to make, not because it is quick; the
declaration carries the measured cost of each one and the reason it is or is not in the set.

    python3 scripts/fast_gate.py                 # the fast set, in cost order
    python3 scripts/fast_gate.py --write-docs    # regenerate the "what it does not run" section
    python3 scripts/fast_gate.py --self-test     # prove the budget and the creep check can fail

Two rules the declaration enforces:

  * a guard that takes more than 1.2x its declared cost fails the gate, by name, with both numbers.
    A slow creep is how a five-minute gate becomes a twenty-minute one without anyone deciding it;
  * the total is a budget, not a target. If the set does not fit, the answer is to move a guard out
    with a why_not, never to raise the budget quietly.

Its success line says "fast gate", never "gate", and it says what it did not run.
"""
from __future__ import annotations

import argparse
import ast
import json
import re
import os
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VERSION_FILE = os.path.join(ROOT, ".github", "actions", "fast-gate", "VERSION")
DECLARATION = os.path.join(ROOT, "gate-declaration.json")
DOCS = os.path.join(ROOT, "docs", "fast-gate.md")
# A guard that takes 0.02s and takes 0.03s on the next run is measurement noise, not a creep. The
# ceiling only means something once the declared cost is large enough to measure, so below that
# the allowance is a flat margin rather than a ratio.
CREEP = 1.2
CREEP_FLOOR_SECONDS = 0.25

# A cost declared on one machine and enforced on another is a declaration about the wrong thing.
# sakshi's lane measured the same guard on the same day: 0.562-0.597s on the authoring box where
# 0.58s was declared, and 0.92s on ubuntu-latest, where the gate enforces it. The work had not
# grown - the machine was different. So a declaration says which machine its numbers came from,
# the declaration carries a factor per machine, and the ceiling is scaled by the ratio between
# the machine running the gate and the machine the number was measured on.
#
# The default for an unnamed machine is 1.0, which applies NO factor. That is deliberately the
# conservative direction: a gate that quietly loosens when it cannot tell what it is running on
# is worse than one that fails loudly, because the loosening is invisible and permanent.
DEFAULT_MACHINE_FACTORS = {"ubuntu-latest": 1.59, "this box": 1.0}


SHA = re.compile(r"^[0-9a-f]{40}$")
TAG = re.compile(r"^v[0-9]+(?:\.[0-9]+)*$")


def ref_problem(ref: str) -> str:
    """Why this ref is not a pin, or "" when it is one.

    A pin to a mutable ref is not a pin. A lane pointing at main gets whatever main holds when it
    runs, so a change that lands without bumping VERSION reaches a lane that never agreed to it -
    and the declaration still says v1, because it is still v1. That is the drift the version
    comparison exists to stop, arriving through the door beside it. A tag or a sha is immutable;
    a branch is a promise. Following a branch is a separate, deliberate mode with its own name,
    not the default.
    """
    if not ref:
        return "no ref was given"
    if SHA.match(ref) or TAG.match(ref):
        return ""
    return ("%r is not a pin. Use a tag (v1) or a full sha; a branch moves underneath the caller "
            "and the version check cannot see a change that did not bump VERSION." % ref)


def version() -> str:
    """The fast gate's own version, so a lane can see which one it got.

    A repository that points at this action is pointing at whatever is at that ref, which is an
    input it does not control. So the action carries a version, prints it in every run, and fails
    when the version a repository declares is not the one that resolved - otherwise the first time
    a lane silently gets a fast gate it did not expect is the first time it matters.
    """
    try:
        with open(VERSION_FILE, encoding="utf-8") as handle:
            return handle.read().strip()
    except OSError:
        return "unknown"


def load(path: str) -> dict:
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def accepts_check(path: str) -> bool:
    """Does this script's own argument parser accept --check?

    The probe used to be `"--check" in the file's text`, and sakshi's check_flag_returns.py
    mentions --check in its docstring only: the fast gate handed it an argument it does not
    accept and the guard exited 2. A sentence in a file is not a fact about what the script
    does with its argv, and this is the same defect as a guard whose docstring described
    coverage it did not have. So the question is asked of the parser: an add_argument call
    naming --check, or a comparison of --check against argv.
    """
    try:
        with open(path, encoding="utf-8") as handle:
            tree = ast.parse(handle.read())
    except (OSError, SyntaxError, ValueError):
        return False
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = getattr(node.func, "attr", None) or getattr(node.func, "id", None)
            if name in ("add_argument", "add_option", "add_parser"):
                for arg in list(node.args) + [kw.value for kw in node.keywords]:
                    if isinstance(arg, ast.Constant) and arg.value == "--check":
                        return True
        if isinstance(node, ast.Compare):
            sides = [node.left] + list(node.comparators)
            if any(isinstance(side, ast.Constant) and side.value == "--check" for side in sides):
                return True
    return False


def command(guard: str, root: str = "") -> list:
    """How the full gate runs this guard: python3 <path>, with --check where it declares one."""
    path = os.path.join(root or ROOT, guard)
    args = [sys.executable, path]
    if accepts_check(path):
        args.append("--check")
    return args


def _have(need: str) -> bool:
    """Is the input this guard needs present here?"""
    if need == "clones":
        return bool(os.environ.get("SOCSUITE_REPOS")) or os.path.isdir(
            os.path.join(os.path.dirname(ROOT), "loghawk"))
    return True


def machine_factors(declaration: dict) -> dict:
    """The factor table, from the declaration or the default above."""
    table = declaration.get("machine_factors") or {}
    merged = dict(DEFAULT_MACHINE_FACTORS)
    for name, value in table.items():
        # A table entry may be a bare number or a record carrying where the number came from: the
        # record is the useful shape, because a factor nobody can trace is the same guess the
        # declared costs used to be. Both are read here so an older declaration still runs.
        number = value.get("factor") if isinstance(value, dict) else value
        try:
            merged[str(name)] = float(number)
        except (TypeError, ValueError):
            continue
    return merged


def current_machine(flag: str = "") -> str:
    """The name of the machine this run is judged on, in the declaration's vocabulary.

    Empty means unnamed, and unnamed is not guessed at: the caller applies no factor and says so.
    A name is taken from --machine when a person gives one, and from the runner's own environment
    when the gate is running on a GitHub runner, which is where it enforces anything.
    """
    if flag:
        return flag
    if os.environ.get("GITHUB_ACTIONS") and os.environ.get("RUNNER_OS"):
        os_name = os.environ["RUNNER_OS"].strip().lower()
        if os_name == "linux":
            return "ubuntu-latest"
        return "windows-latest" if os_name == "windows" else os_name
    return ""


def resolve_machine(name: str, table: dict) -> str:
    """The table key a declaration's reference_machine names, or "".

    reference_machine is prose in every declaration that already exists - "this box, 2027-01-02",
    "the authoring box" - and prose is what a reader needs. It is not what a lookup needs, so a
    name is resolved to the longest table key it contains: exact first, then the longest key that
    appears in it. A name no key appears in resolves to "", and the caller applies no factor and
    says which name it could not place, rather than silently scaling by 1.0 as if it had matched.
    """
    if not name:
        return ""
    if name in table:
        return name
    lowered = name.lower()
    hits = [key for key in table if key.lower() in lowered]
    return max(hits, key=len) if hits else ""


def machine_ratio(declaration: dict, running: str, declared: str) -> tuple:
    """(ratio, note) for this pair of machines: how much slower the running machine is.

    Both names have to be in the table. A name the table does not carry gets no factor, and the
    note says which name it was, so a red is self-explaining rather than arithmetic a reader has
    to reconstruct.
    """
    table = machine_factors(declaration)
    if not running:
        return 1.0, ("this machine is unnamed, so no factor was applied: the declared cost is "
                     "enforced as it stands")
    if not declared:
        declared = running
    running = resolve_machine(running, table)
    declared = resolve_machine(declared, table)
    if not running or not declared:
        missing = declared or "the machine the cost was measured on"
        return 1.0, ("%r is not a machine in machine_factors, so no factor was applied" % missing)
    ratio = table[running] / table[declared]
    return ratio, ("factor %.2f on %s against %.2f on %s, so the declared cost is scaled by %.2f"
                   % (table[running], running, table[declared], declared, ratio))


def run_fast(declaration: dict, verbose: bool = True, root: str = "", machine: str = "",
             observed: dict = None) -> tuple:
    """(failures, total seconds). A failure is a string a reader can act on.

    `observed`, when given, is filled with {guard: seconds} for every guard that ran, which is what
    --write-measured rewrites the declaration from: the figure this machine printed, on this
    machine, rather than a number carried in from somewhere else.
    """
    fast = sorted((g for g in declaration["guards"] if g.get("fast")), key=lambda g: g["cost_seconds"])
    failures = []
    total = 0.0
    skipped = []
    for entry in fast:
        need = entry.get("needs", "nothing")
        if need != "nothing" and not _have(need):
            skipped.append((entry["guard"], need))
            if verbose:
                print("%-7s %6s   %s (needs %s)" % ("SKIP", "-", entry["guard"], need))
            continue
        started = time.time()
        try:
            done = subprocess.run(command(entry["guard"], root), cwd=root or ROOT,
                                  capture_output=True, text=True,
                                  timeout=max(60, int(entry["cost_seconds"] * 20)))
            code = done.returncode
            said = ((done.stdout or "") + (done.stderr or "")).strip().splitlines()
        except subprocess.TimeoutExpired:
            code, said = "timeout", []
        spent = time.time() - started
        total += spent
        if observed is not None:
            observed[entry["guard"]] = spent
        if verbose:
            print("%-7s %6.2fs  %s" % ("ok" if code == 0 else "FAIL", spent, entry["guard"]))
        if code != 0:
            failures.append("%s exited %s: %s" % (entry["guard"], code,
                                                  said[-1] if said else "it printed nothing"))
            continue
        ratio, why = machine_ratio(declaration, machine, entry.get("reference_machine", ""))
        allowed = entry["cost_seconds"] * ratio
        ceiling = max(allowed * CREEP, allowed + CREEP_FLOOR_SECONDS)
        if spent > ceiling:
            failures.append(
                "%s took %.2fs against a declared %.2fs measured on %s (%.0f%% over, %s; ceiling "
                "%.2fs). Move it out of the fast set with a why_not, or re-measure the declaration "
                "with --write-measured on the machine that runs the gate - do not raise the budget."
                % (entry["guard"], spent, entry["cost_seconds"],
                   entry.get("reference_machine") or "an unnamed machine",
                   (spent / max(entry["cost_seconds"], 0.01) - 1) * 100, why, ceiling))
    budget = declaration["budget_seconds"]
    if total > budget:
        failures.append("the fast set took %.1fs against a %.0fs budget" % (total, budget))
    return failures, total, skipped


def docs_section(declaration: dict) -> str:
    slow = sorted((g for g in declaration["guards"] if not g.get("fast")),
                  key=lambda g: -g["cost_seconds"])
    lines = ["# What the fast gate does not run", "",
             "Generated by `scripts/fast_gate.py --write-docs` from `gate-declaration.json`. "
             "Do not edit by hand.", "",
             "%d guard(s), %.1f seconds in the full gate:" % (len(slow), sum(g["cost_seconds"] for g in slow)),
             ""]
    for entry in slow:
        lines.append("- `%s` (%.2fs) - %s" % (entry["guard"], entry["cost_seconds"],
                                               entry.get("why_not", "not chosen")))
    return "\n".join(lines) + "\n"


def self_test() -> int:
    """Prove the two rules can fail: a guard over budget, and a guard past its declared cost."""
    import tempfile
    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        slow = os.path.join(tmp, "slow.py")
        with open(slow, "w", encoding="utf-8") as handle:
            handle.write("import time\ntime.sleep(0.4)\n")
        quick = os.path.join(tmp, "quick.py")
        with open(quick, "w", encoding="utf-8") as handle:
            handle.write("print('ok')\n")
        # A guard that creeps past its declared cost, inside a budget that would otherwise pass.
        declaration = {"budget_seconds": 10, "guards": [
            {"guard": slow, "cost_seconds": 0.05, "fast": True},
            {"guard": quick, "cost_seconds": 0.05, "fast": True}]}
        got, total, _skipped = run_fast(declaration, verbose=False)
        if not any("over" in f and "declared" in f for f in got):
            print("self-test FAILED: a guard 8x its declared cost was not reported")
            failures += 1
        else:
            print("self-test ok      a guard past its declared cost is refused")
        # A budget smaller than the set.
        declaration["budget_seconds"] = 0.01
        got, total, _skipped = run_fast(declaration, verbose=False)
        if not any("budget" in f for f in got):
            print("self-test FAILED: a set over budget was not reported")
            failures += 1
        else:
            print("self-test ok      a set over budget is refused")
        # A guard that fails.
        broken = os.path.join(tmp, "broken.py")
        with open(broken, "w", encoding="utf-8") as handle:
            handle.write("raise SystemExit('nope')\n")
        declaration = {"budget_seconds": 10, "guards": [
            {"guard": broken, "cost_seconds": 0.5, "fast": True}]}
        got, total, _skipped = run_fast(declaration, verbose=False)
        if not any("exited" in f for f in got):
            print("self-test FAILED: a failing guard was not reported")
            failures += 1
        else:
            print("self-test ok      a failing guard is refused")
    return 1 if failures else 0


def write_measured(declaration: dict, observed: dict, machine: str, path: str) -> int:
    """Rewrite the declaration's costs from what this machine just measured.

    A declaration corrected from the figure the gate printed on the machine that printed it needs
    no factor and no guess: the number and the machine it belongs to move together. An unnamed
    machine is refused, because a cost with no machine attached is the defect this exists for.
    """
    if not machine:
        print("REFUSED: this machine is unnamed, so a cost measured here would name no machine - "
              "pass --machine <name> and add that name to machine_factors")
        return 1
    if not observed:
        print("REFUSED: no guard ran, so there is nothing to write")
        return 1
    changed = 0
    for entry in declaration["guards"]:
        name = entry["guard"]
        if name not in observed:
            continue
        new_cost = round(observed[name], 2)
        if abs(new_cost - float(entry.get("cost_seconds", 0))) >= 0.005:
            entry["cost_seconds"] = new_cost
            changed += 1
        entry["reference_machine"] = machine
    declaration["measured_on"] = machine
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(declaration, indent=1, ensure_ascii=False) + "\n")
    print("wrote %s: %d cost(s) changed, every cost now names %s as the machine it was measured on"
          % (os.path.relpath(path, ROOT), changed, machine))
    return 0


def main(argv: list = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--declaration", default=DECLARATION)
    parser.add_argument("--write-docs", action="store_true",
                        help="regenerate %s from the declaration" % os.path.relpath(DOCS, ROOT))
    parser.add_argument("--self-test", action="store_true", help="prove the budget and creep rules fail")
    parser.add_argument("--expect-version", default="",
                        help="the fast-gate version this repository declares; the run fails when it "
                             "is not the one that resolved")
    parser.add_argument("--print-version", action="store_true", help="print the version and exit")
    parser.add_argument("--check-ref", default="",
                        help="refuse a ref that is not a tag or a full sha")
    parser.add_argument("--root", default="",
                        help="the repository whose declaration and guards to run; the action runs "
                             "the script from soc-suite against the caller's repository")
    parser.add_argument("--machine", default="",
                        help="the name of the machine this run is judged on, as machine_factors "
                             "spells it; the gate reads it from the runner's own environment when "
                             "it is running on one, and applies no factor when it is unnamed")
    parser.add_argument("--write-measured", action="store_true",
                        help="rewrite every fast guard's cost from what this machine just measured, "
                             "naming this machine as the one the numbers belong to")
    args = parser.parse_args(argv)
    if args.check_ref:
        problem = ref_problem(args.check_ref)
        if problem:
            print("REFUSED: " + problem)
            return 1
        print("ref ok: %s is a pin" % args.check_ref)
        return 0
    if args.print_version:
        print("fast-gate v%s" % version())
        return 0
    declared = args.expect_version or str(load(args.declaration).get("fast_gate_version", ""))
    if declared and declared != version():
        print("REFUSED: this repository declares fast-gate v%s and the action resolved v%s. Bump "
              "the pin and update gate-declaration.json in the same landing, or point at the "
              "version you meant - the diff is the record of which fast gate this repository runs."
              % (declared, version()))
        return 1
    if args.self_test:
        return self_test()
    if not os.path.exists(args.declaration):
        print("cannot decide: no declaration at %s, so there is no fast set to run" % args.declaration)
        return 3
    declaration = load(args.declaration)
    root = os.path.abspath(args.root) if args.root else ROOT
    if args.write_docs:
        os.makedirs(os.path.dirname(DOCS), exist_ok=True)
        with open(DOCS, "w", encoding="utf-8") as handle:
            handle.write(docs_section(declaration))
        print("wrote %s from %s" % (os.path.relpath(DOCS, ROOT), os.path.relpath(args.declaration, ROOT)))
        return 0
    machine = current_machine(args.machine)
    observed = {} if args.write_measured else None
    failures, total, skipped = run_fast(declaration, root=root, machine=machine, observed=observed)
    if args.write_measured:
        return write_measured(declaration, observed, machine, args.declaration)
    fast = [g for g in declaration["guards"] if g.get("fast")]
    table = machine_factors(declaration)
    factor_note = ("machine_factors: %s; each guard's cost is scaled by factor(running)/factor(the "
                   "machine its number was measured on)"
                   % ", ".join("%s %.2f" % (name, value) for name, value in sorted(table.items())))
    for failure in failures:
        print("FAIL " + failure)
    if failures:
        print("fast gate failed: %d of %d declared fast guard(s), %.1fs of %.0fs budget. "
              "This is the fast set, not the full gate." % (len(failures), len(fast), total,
                                                            declaration["budget_seconds"]))
        return 1
    print("fast-gate v%s" % version())
    ran = len(fast) - len(skipped)
    print("judged on %s; %s" % (machine or "an unnamed machine", factor_note))
    print("fast gate ok: %d of %d declared fast guard(s) ran, %.1fs of %.0fs budget; the full gate "
          "is not run (%d guard(s) are outside this set, see docs/fast-gate.md)"
          % (ran, len(fast), total, declaration["budget_seconds"],
             len(declaration["guards"]) - len(fast)))
    if skipped:
        # Never silently green: a guard that could not look is named, with what it needed.
        print("not proven here: %d guard(s) skipped for a missing input - %s. This run does not "
              "prove them; the full gate covers them where their input exists (figures.yml clones "
              "the tool repositories, and the hourly sweep runs with all sixteen). A green fast "
              "gate is never a reason to drop the full gate: %d guard(s) outside this set and %d "
              "skipped here would disappear with it."
              % (len(skipped), ", ".join("%s (needs %s)" % pair for pair in skipped),
                 len(declaration["guards"]) - len(fast), len(skipped)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
