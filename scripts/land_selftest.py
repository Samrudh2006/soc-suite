#!/usr/bin/env python3
"""Prove this lane's landing gate can refuse, in the two environments that matter.

A gate nobody has seen refuse is a gate nobody knows works. This script breaks a test on
purpose and requires scripts/land.py to refuse - and to name what it refused as "the test
suite", not as a word from the middle of the sentence, which is the fault that let a red suite
land in PhishScope on 2027-01-01. Then, with --full, it plants the other fault: a browser guard
that passes with no browser on PATH, which is a guard that measured nothing.

    python3 scripts/land_selftest.py           # the suite half, about a minute
    python3 scripts/land_selftest.py --full    # and the browser half

Nothing is pushed: every run passes --dry-run, and the planted files are removed in a finally.
Exit 0 both faults were caught, 1 one was not, 3 the gate could not be run at all.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import signal
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BREAK = os.path.join(ROOT, "tests", "test_land_selftest_break.py")
GUARD = os.path.join(ROOT, "scripts", "check_table_scroll.py")
SKIP = os.path.join(ROOT, "scripts", "land_skip.json")
MARK = "scripts/land_selftest.py"

# Every planted fault is registered here before it is written, so a restore path exists that does
# not depend on the process finishing. On 2027-01-01 loghawk's cannot-decide case was cut at 110 s
# by the sandbox's command cap and left its planted stub in scripts/check_quantity_phrases.py; it
# noticed and restored by hand, which is not a control. A killed selftest leaves a mutated guard in
# the tree with nothing saying why, and the next run inherits it.
_PLANTED = {}


def plant(path: str, text: str) -> None:
    """Write a planted fault, remembering what was there so it can be put back."""
    if path not in _PLANTED:
        _PLANTED[path] = open(path, "rb").read() if os.path.exists(path) else None
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)


def restore_all() -> None:
    """Put every planted file back, or remove it when it was created here."""
    for path, original in list(_PLANTED.items()):
        if original is None:
            if os.path.exists(path):
                os.unlink(path)
        else:
            with open(path, "wb") as handle:
                handle.write(original)
        _PLANTED.pop(path, None)


def _on_signal(signum, frame):
    # The polite kill: SIGTERM and SIGINT arrive with a chance to put the tree back. Only the
    # startup check below covers kill -9, which is why both exist.
    restore_all()
    print("restored %d planted file(s) after signal %d" % (len(_PLANTED), signum), file=sys.stderr)
    sys.exit(128 + signum)


def leftover() -> list:
    """Planted files a previous run left behind, found by their own marker."""
    found = []
    for path in (BREAK, GUARD):
        try:
            if MARK in open(path, encoding="utf-8").read():
                found.append(path)
        except OSError:
            continue
    try:
        data = json.load(open(SKIP, encoding="utf-8"))
        if isinstance(data, dict) and data.get("_planted_by") == MARK:
            found.append(SKIP)
    except (OSError, ValueError):
        pass
    return found


def run(*extra):
    done = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "land.py")]
                          + list(extra) + ["--dry-run", "selftest", "README.md"],
                          cwd=ROOT, capture_output=True, text=True)
    return done.returncode, (done.stdout or "") + (done.stderr or "")


def suite_half() -> list:
    problems = []
    plant(BREAK, '"""Planted by scripts/land_selftest.py; removed by its restore path."""\n\n\n'
                 'def test_the_landing_gate_refuses_a_red_suite():\n'
                 '    assert False, "planted by land_selftest"\n')
    try:
        code, output = run()
    finally:
        restore_all()
    if code != 1:
        problems.append("a failing suite did not stop the landing: land.py exited %d" % code)
    match = re.search(r"REFUSED: \d+ guard\(s\) failed: (.+)", output)
    if not match:
        problems.append("the refusal named no guard: %r" % output.strip().splitlines()[-3:])
    else:
        named = [part.strip() for part in match.group(1).split(",")]
        if "the test suite" not in named:
            problems.append("the refusal named %r, and the suite is 'the test suite'" % named)
    if "gate run in" not in output:
        problems.append("the gate did not say which environment it ran in: %r"
                        % output.strip().splitlines()[:3])
    if not problems:
        print("ok   a planted failing test stops the landing, and the refusal names 'the test suite'")
    return problems


def browser_half() -> list:
    problems = []
    # The fault: a browser guard that reports a pass when the browser is absent. Planted in the
    # field the rule reads - the exit status - not in its prose.
    stub = ('#!/usr/bin/env python3\n'
            '"""Planted by scripts/land_selftest.py: a browser guard that passes with no browser."""\n'
            'import sys\n\n'
            'print("table scroll: 5 page(s), 27 table(s), 0 problem(s)")\n'
            'sys.exit(0)\n')
    plant(GUARD, stub)
    try:
        code, output = run("--full")
    finally:
        restore_all()
    if code != 1:
        problems.append("a browser guard that passes with no browser did not stop the landing: "
                        "land.py exited %d" % code)
    if "exited 0 with no browser on PATH" not in output:
        problems.append("the refusal did not name the guard and its status: %r"
                        % [line for line in output.splitlines() if "REFUSED" in line][:2])
    if not problems:
        print("ok   a browser guard that passes with no browser stops the landing, and is named")
    return problems


def cannot_decide_half() -> list:
    """A guard that could not decide must refuse the landing unless the lane declared it.

    Exit 3 is cannot-decide, not a pass. dangle's sweep reported one on 2027-01-01 - a guard that
    ran without its instrument - and the rule this case pins is that the landing gate refuses it
    unless the guard is named in scripts/land_skip.json with a reason. A gate that lets an
    unmeasured guard through is the fault the whole gate exists to catch.
    """
    problems = []
    stub = ('#!/usr/bin/env python3\n'
            '"""Planted by scripts/land_selftest.py: a guard that cannot decide."""\n'
            'import sys\n\n'
            'print("table scroll: cannot decide - the browser never answered, so nothing was measured",\n'
            '      file=sys.stderr)\n'
            'sys.exit(3)\n')
    plant(GUARD, stub)
    try:
        code, output = run()
    finally:
        restore_all()
    if code != 1:
        problems.append("a guard that could not decide did not stop the landing: land.py exited %d"
                        % code)
    if "check_table_scroll.py" not in output:
        problems.append("the refusal did not name the guard that could not decide: %r"
                        % [line for line in output.splitlines() if "REFUSED" in line][:2])
    if "cannot decide" not in output and "failed:" not in output:
        problems.append("the refusal did not say what the guard reported: %r"
                        % [line for line in output.splitlines() if "REFUSED" in line][:2])
    if not problems:
        print("ok   a guard that could not decide stops the landing, and is named")
    return problems


def spelling_half() -> list:
    """A declaration written as `check_staged.py` must defer `scripts/check_staged.py`.

    dangle's first fix refused a guard that was declared, because the sweep names it
    `scripts/check_x.py` and the declaration said `check_x.py`. Two spellings of one guard not
    comparing equal is a gate that refuses correct work, which is how a lane switches a gate off -
    the mirror image of the hole the names file closes.
    """
    problems = []
    data = json.load(open(SKIP, encoding="utf-8"))
    short = {"_planted_by": MARK}
    for name, why in data.items():
        if name.startswith("_"):
            short[name] = why
        else:
            short[os.path.basename(name)] = why
    plant(SKIP, json.dumps(short, indent=2) + "\n")
    try:
        code, output = run()
    finally:
        restore_all()
    if code != 0:
        problems.append("a declaration written as a bare file name did not defer its guard: "
                        "land.py exited %d: %r" % (code, [l for l in output.splitlines() if "REFUSED" in l][:2]))
    if "deferred" not in output:
        problems.append("the run deferred nothing, so this case proved nothing: %r"
                        % output.splitlines()[-3:])
    if not problems:
        print("ok   a declaration spelled without its directory still defers its guard")
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--full", action="store_true", help="also prove the browser half")
    args = parser.parse_args()
    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)
    stale = leftover()
    if stale:
        print("REFUSED: a previous run left a planted fault in the tree: %s. Nothing here can tell "
              "a leftover from a real edit except the marker it carries, so put them back before "
              "running:\n  git checkout -- %s"
              % (", ".join(os.path.relpath(p, ROOT) for p in stale),
                 " ".join(os.path.relpath(p, ROOT) for p in stale)), file=sys.stderr)
        return 3
    problems = (suite_half() + cannot_decide_half() + spelling_half()
                + (browser_half() if args.full else []))
    for problem in problems:
        print("FAIL " + problem, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
