#!/usr/bin/env python3
"""Refuse a console worker that hands one run's file text to another run's name.

On 2027-01-02 the hub console answered a reader who uploaded a file with "that did not run"
and a traceback ending `NameError: name '_hub_text' is not defined`. The worker put the file's
text into one shared Python global and deleted it when its run finished, so a second run that
started while the first was still going lost the name mid-flight. The sample button is one run
at a time, which is why the page had never shown it.

Two rules, both about the same thing - a name that belongs to the worker rather than to the run:

  1. `pyodide.globals.set` must be given a name built at run time, never a string literal. A
     literal is a name every run shares.
  2. `pyodide.globals.delete` must sit in a `finally`, so a run that throws still cleans up after
     itself and no other run depends on it.

    python3 scripts/check_console_worker.py              # check console/worker.js
    python3 scripts/check_console_worker.py --self-test  # prove the guard can fail

The self-test plants the shared name back and requires a refusal, then plants the fixed shape and
requires a pass: a guard that only reads today's text has never been seen to work.
"""
from __future__ import annotations

import argparse
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORKER = os.path.join(ROOT, "console", "worker.js")

RULES = 3
SET_LITERAL = re.compile(r'globals\.set\(\s*"([^"]*)"')
SET_VAR = re.compile(r"globals\.set\(\s*([A-Za-z_$][\w$]*)\s*,")
DELETE = re.compile(r"globals\.delete\(")


def problems(text: str) -> list:
    """What is wrong with this worker source, in the order a reader needs it."""
    found = []
    for match in SET_LITERAL.finditer(text):
        line = text.count("\n", 0, match.start()) + 1
        found.append(
            'line %d: globals.set("%s", ...) uses a fixed name; one run deletes it under '
            "another. Build the name per run and pass that."
            % (line, match.group(1)))
    for match in SET_VAR.finditer(text):
        name = match.group(1)
        assigned = re.search(r'(?:const|let|var)\s+%s\s*=\s*([^;\n]+)' % re.escape(name), text)
        if assigned and re.fullmatch(r'"[^"]*"', assigned.group(1).strip()):
            line = text.count("\n", 0, assigned.start()) + 1
            found.append(
                'line %d: %s is a string literal, so every run shares the name; build it from a '
                "per-run counter." % (line, name))
    for match in DELETE.finditer(text):
        line = text.count("\n", 0, match.start()) + 1
        before = text[:match.start()]
        window = before[-800:]
        if "finally {" not in window:
            found.append(
                "line %d: globals.delete(...) is not in a finally; a run that throws leaves its "
                "name behind and a later run cannot tell whose it is." % line)
    return found


def report(path: str, found: list) -> int:
    name = os.path.relpath(path, ROOT) if path.startswith(ROOT) else path
    if not found:
        # The success line carries its own count, because a reader (and check_all) takes the
        # last line for the number: "ok" alone was read as a count with no unit.
        print("ok      %s  %d rule(s) checked, 0 problem(s)" % (name, RULES))
        return 0
    for problem in found:
        print("REFUSED %s: %s" % (name, problem))
    return 1


OLD = '''        pyodide.globals.set("_hub_text", text);
        out = await pyodide.runPythonAsync(`hub_${m.tool}(_hub_text, ${JSON.stringify(m.name)})`);
        pyodide.globals.delete("_hub_text");
'''

FIXED = '''        const slot = "_hub_text_" + (++runSeq);
        pyodide.globals.set(slot, text);
        try {
          out = await pyodide.runPythonAsync(`hub_${m.tool}(${slot}, ${JSON.stringify(m.name)})`);
        } finally {
          pyodide.globals.delete(slot);
        }
'''

LEAKY = '''        const slot = "_hub_text_" + (++runSeq);
        pyodide.globals.set(slot, text);
        out = await pyodide.runPythonAsync(`hub_${m.tool}(${slot}, ${JSON.stringify(m.name)})`);
        pyodide.globals.delete(slot);
'''


def self_test() -> int:
    """Plant each fault and require the guard to see it, then plant the fix and require a pass."""
    cases = [
        ("the shared name the page shipped", OLD, 1, "fixed name"),
        ("the fixed shape", FIXED, 0, None),
        ("the fix without a finally", LEAKY, 1, "not in a finally"),
    ]
    failures = 0
    for label, source, want, needle in cases:
        found = problems(source)
        got = 1 if found else 0
        if got != want:
            print("self-test FAILED %s: wanted %d problem(s), got %d" % (label, want, len(found)))
            failures += 1
            continue
        if needle and not any(needle in problem for problem in found):
            print("self-test FAILED %s: no problem mentions %r" % (label, needle))
            failures += 1
            continue
        print("self-test ok      %s" % label)
    return 1 if failures else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--worker", default=WORKER, help="worker source to check")
    parser.add_argument("--self-test", action="store_true", help="prove the guard can fail")
    args = parser.parse_args()
    if args.self_test:
        return self_test()
    if not os.path.exists(args.worker):
        print("cannot decide: %s does not exist" % args.worker)
        return 3
    with open(args.worker, encoding="utf-8") as handle:
        text = handle.read()
    return report(args.worker, problems(text))


if __name__ == "__main__":
    raise SystemExit(main())
