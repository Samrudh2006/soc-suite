#!/usr/bin/env python3
"""Every guard is shown to fail on a planted fault, in a copy, and to pass without it.

This is the canonical harness. Every repository that has one carries a copy of this file and a hash guard
comparing it to this one, the way tools/push.sh works: nine divergent harnesses were measured on 2027-01-02
(224 to 1689 lines, no two alike), and a fix in one of them moved the problem to the next repository. A
repository that cannot take this file is a declared exception with a reason, listed, not a silent
divergence.

It reports the three outcomes the fleet reference defines (docs/check-all-timings.md):

    ok          a fault was planted and the guard rejected it with its own words       -> 0
    unverified  the case could not be executed - the text to break is gone, the        -> 3
                instrument is missing, the copy could not be made
    FAIL        a guard passed with its fault planted, or was already red on a clean    -> 1
                copy, so its case proves nothing

Exit 3 is cannot-decide: it permits a landing and is never reported as green.

A guard that has only ever been run against a correct tree has never executed the code that
prints FAIL and exits non-zero. Its pass line is a claim about the repository; whether it can
reject anything is a separate claim, and until something makes it fail that second claim is
unproven. This runs each case from scripts/guard_failures.json:

    1. copy the tree to a temporary directory (no .git, no caches)
    2. run the guard there unchanged and require it to pass - a guard that is already red on a
       clean copy proves nothing about the mutation
    3. plant one fault, check the bytes actually changed, run the guard again and require a
       non-zero exit and its own words in the output
    4. throw the copy away

    python3 scripts/check_guards_fail.py            # every case
    python3 scripts/check_guards_fail.py --guard check_palette.py
    python3 scripts/check_guards_fail.py --list     # the ratchet: which guards have a case

The ratchet is the floor in the JSON: a guard added without a case does not lower the number,
it just leaves the count short of the total, and the run prints both so the gap is visible on
every build rather than in a report nobody re-reads.

This is not part of check_all: it copies the tree per case, so it is a slow deliberate run, not
something to pay for on every gate. It reports "unverified" rather than failing when a case
cannot be executed at all.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CASES = os.path.join(ROOT, "scripts", "guard_failures.json")
IGNORE = shutil.ignore_patterns(".git", "__pycache__", "*.pyc", ".mypy_cache", ".pytest_cache")


def _load():
    """The cases file, or an empty declaration when the repository has not written one yet.

    A missing file is cannot-decide, not a crash: a repository that has not written its first case has
    nothing to prove and must say so in the harness's own vocabulary. Measured 2027-01-02, when the
    canonical was first run in a tree with no cases and died with a traceback.
    """
    try:
        with open(CASES, encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError:
        return {}
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _guards():
    found = []
    for folder in ("scripts", "bench"):
        path = os.path.join(ROOT, folder)
        if not os.path.isdir(path):
            continue
        for name in sorted(os.listdir(path)):
            if name.startswith("check_") and name.endswith(".py"):
                found.append(os.path.join(folder, name).replace(os.sep, "/"))
    return found


def _run(copy_root, guard):
    return subprocess.run([sys.executable, os.path.join(copy_root, guard)],
                          cwd=copy_root, capture_output=True, text=True, timeout=300)


def _git(cwd, *args, env=None):
    return subprocess.run(["git"] + list(args), cwd=cwd, capture_output=True, text=True,
                          env=env, timeout=120)


def _seed_repo(copy, spec):
    """A throwaway repository for a guard whose subject is the history or the index.

    Three guards here read `git show`, `git ls-files --stage` or the commit identities, so a
    working-tree mutation is invisible to them: they answer from the index. Copying the tree
    without .git made them un-testable, and calling them un-mutable was wrong - a temp repo
    with one honest commit gives them exactly what they read.
    """
    name = spec.get("name", "Venkata Satya Samrudh Dwivedula")
    email = spec.get("email", "samrudhdwivedula12@gmail.com")
    steps = [("init", "-q"), ("config", "user.name", name), ("config", "user.email", email),
             ("add", "-A"), ("-c", "core.hooksPath=/dev/null", "commit", "-q", "-m", "seed")]
    for step in steps:
        done = _git(copy, *step)
        if done.returncode != 0:
            return "the throwaway repository could not be seeded (%s): %s" % (
                " ".join(step), (done.stderr or done.stdout).strip()[:160])
    return None


def _apply_git_fault(copy, spec):
    mode = spec.get("mode", "unstaged")
    if mode == "wrong_identity":
        done = _git(copy, "-c", "user.name=Claude", "-c", "user.email=bot@example.com",
                    "commit", "-q", "--allow-empty", "-m", "a commit nobody would sign")
    elif mode == "assume_unchanged":
        done = _git(copy, "update-index", "--assume-unchanged", spec["path"])
    elif mode == "rm_cached":
        done = _git(copy, "rm", "-q", "--cached", spec["path"])
    elif mode == "unstaged":
        return None          # the file edit itself is the fault; the index still holds the old bytes
    else:
        return "unknown git fault mode %r" % mode
    if done.returncode != 0:
        return "the git fault %r could not be planted: %s" % (
            mode, (done.stderr or done.stdout).strip()[:160])
    return None


def _one(case, index):
    guard = case["guard"]
    fault = case["fault"]
    target = os.path.join(ROOT, fault["file"])
    if not os.path.exists(target):
        return "unverified", "%s: %s does not exist" % (guard, fault["file"])
    with open(target, encoding="utf-8") as fh:
        original = fh.read()
    if fault["find"] not in original:
        return "unverified", ("%s: the text to break is not in %s any more, so the case is stale"
                              % (guard, fault["file"]))
    copy_root = tempfile.mkdtemp(prefix="vajra-guardfail-%02d-" % index)
    try:
        copy = os.path.join(copy_root, "repo")
        shutil.copytree(ROOT, copy, ignore=IGNORE, symlinks=True)
        git_spec = case.get("git")
        if git_spec:
            problem = _seed_repo(copy, git_spec)
            if problem:
                return "unverified", "%s: %s" % (guard, problem)
        clean = _run(copy, guard)
        if clean.returncode != 0:
            tail = (clean.stdout + clean.stderr).strip().splitlines()
            last = tail[-1][:160] if tail else "no output"
            # A guard that exits non-zero without printing a verdict has not found a fault - it could
            # not look. Measured 2027-01-02 in beaconhunter: check_commit_identity with git off PATH
            # exits 1 with a FileNotFoundError and rc=0 with git present, and the aggregate read that
            # as a fault in the tree. Only a guard that says what it found is red; a traceback is
            # cannot-decide, and naming the missing instrument is the guard's own job (the per-guard
            # `shutil.which` check is the precise version of this same rule).
            if "Traceback (most recent call last)" in (clean.stdout + clean.stderr) \
                    or not any(word in (clean.stdout + clean.stderr) for word in
                               ("FAIL", "PROBLEM", "STALE", "ok ", "ok   ", "cannot decide")):
                return "unverified", ("%s exited %d without a verdict on an unmodified copy, so it "
                                      "could not look rather than found a fault: %s"
                                      % (guard, clean.returncode, last))
            return "fail", ("%s is already red on an unmodified copy, so this case proves nothing: "
                            "%s" % (guard, last))
        mutated = original.replace(fault["find"], fault["replace"], 1)
        if mutated == original:
            return "fail", "%s: the mutation changed nothing" % guard
        with open(os.path.join(copy, fault["file"]), "w", encoding="utf-8") as fh:
            fh.write(mutated)
        if git_spec:
            problem = _apply_git_fault(copy, git_spec)
            if problem:
                return "unverified", "%s: %s" % (guard, problem)
        after = _run(copy, guard)
        if after.returncode == 0:
            return "fail", ("%s passed on a tree where %s was broken (%s), so its failure branch "
                            "has never been shown to work"
                            % (guard, fault["file"], fault.get("what", "a planted fault")))
        output = after.stdout + after.stderr
        expect = fault.get("expect")
        if expect and expect not in output:
            return "fail", ("%s rejected the mutation but not with its own words: expected %r, got "
                            "%r" % (guard, expect, output.strip().splitlines()[-1][:160]
                                    if output.strip() else ""))
        return "ok", "%s rejected %s: %s" % (
            guard, fault.get("what", "the planted fault"),
            (expect or output.strip().splitlines()[-1][:120]))
    finally:
        shutil.rmtree(copy_root, ignore_errors=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--guard", help="run only this guard's case(s)")
    parser.add_argument("--list", action="store_true", help="print the ratchet and exit")
    args = parser.parse_args(argv)
    data = _load()
    cases = data.get("cases") or []
    floor = int(data.get("floor") or 0)
    if not cases:
        print("unverified: %s holds no cases, so no guard was shown to fail"
              % os.path.relpath(CASES, ROOT))
        return 3
    guards = _guards()
    covered = {case["guard"] for case in cases}
    uncovered = [guard for guard in guards if guard not in covered]
    if args.list:
        declared = set(data.get("cannot_be_mutated_here") or {}) & set(guards)
        # max(0, ...) because a declared guard can also carry a case, which made this print "-1
        # still to write" in vajra on 2027-01-02. A count that can go negative is a count nobody
        # can act on.
        print("%d of %d guard(s) have a planted-fault case (floor %d); %d declared un-mutable "
              "here; %d still to write"
              % (len(covered & set(guards)), len(guards), floor, len(declared),
                 max(0, len(set(guards) - covered - set(declared)))))
        for guard in uncovered:
            print("  %s: %s" % ("declared" if guard in declared else "to write", guard))
        return 0
    if args.guard:
        cases = [case for case in cases if case["guard"].endswith(args.guard)]
        if not cases:
            print("unverified: no case names %r, so nothing was run" % args.guard)
            return 3
    failures = 0
    unverified = 0
    for index, case in enumerate(cases):
        status, message = _one(case, index)
        if status == "ok":
            print("ok   %s" % message)
        elif status == "unverified":
            print("unverified %s" % message)
            unverified += 1
        else:
            print("FAIL %s" % message, file=sys.stderr)
            failures += 1
    proven = len(covered & set(guards))
    declared = {name: why for name, why in (data.get("cannot_be_mutated_here") or {}).items()
                if name in guards}
    unnamed = sorted(set(guards) - covered - set(declared))
    # The list comes before the summary on purpose: a gate is judged by its LAST line, and a
    # run whose last line is "to write: <guard>" carries no count at all - check_all read this
    # harness as "count-without-unit" and failed the tests job on it (2027-01-02). The numbers
    # a reader and a gate both want are the last thing printed.
    for name in unnamed:
        print("  to write: %s" % name)
    print("\n%d of %d guard(s) have a planted-fault case (floor %d); %d declared un-mutable here "
          "with the route that runs them; %d still to write; %d case(s) run, %d failure(s), "
          "%d unverified"
          % (proven, len(guards), floor, len(declared), len(unnamed), len(cases), failures,
             unverified))
    if proven < floor:
        print("FAIL %d guard(s) are short of the floor %d" % (proven, floor), file=sys.stderr)
        return 1
    if failures:
        return 1
    if unverified:
        # Cannot-decide, not green: something could not be executed, and a landing may proceed on
        # this while the report names what was not proved.
        print("cannot decide: %d case(s) could not be executed, so this run does not prove those "
              "guards" % unverified, file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
