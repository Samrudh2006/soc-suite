#!/usr/bin/env python3
"""A file that starts a browser must take its whole process tree down.

Measured on 2026-12-30 across the seventeen clones this suite publishes from: three
start a browser inside a check, and none of them reaps the process group. Zero files
in any clone mentioned killpg, start_new_session, detached:true or a negative-pid
kill. The box carried 787 chrome processes and 15 defunct pythons, and a check that
opens no browser at all hung for a hundred seconds because its socket was never
answered - the lane whose check hung was innocent, and the lanes that caused it never
saw a symptom.

Two shapes leak. A direct child kill (`chrome.kill()`) sends SIGTERM to the parent
only; Chrome's zygote and renderers are its children and outlive it. And a close that
runs after the work rather than in a `finally` leaves everything alive when the work
throws.

So this answers one question per file, and prints both halves of the answer: does the
file start a browser, and does it start one in its own process group and kill that
group? "No browser here" and "browser with a teardown" are different answers, and a
pass line that does not say which is which is how the second became the first across
three repositories.

    python3 scripts/check_browser_teardown.py                 # this repository
    python3 scripts/check_browser_teardown.py --repos-dir ..  # every clone beside it
"""

from __future__ import annotations

import argparse
import glob
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

SUFFIXES = (".py", ".mjs", ".js", ".ts", ".sh")
SKIP_DIRS = {"node_modules", ".git", "__pycache__", ".venv", "venv"}
# The reference implementation and the tests that prove this check can fail both contain
# the markers as text; scanning them would report the guard as its own violation.
SKIP_FILES = {"scripts/check_browser_teardown.py", "scripts/browser_session.py",
              "tests/test_browser_teardown.py"}

LAUNCH = [
    re.compile(r"chromium\.launch\s*\("),
    re.compile(r"puppeteer\.launch\s*\("),
    re.compile(r"(?:spawn|Popen)\s*\(\s*\[?\s*(?:CHROME|chrome|CHROME_PATH|executablePath)\b"),
    re.compile(r"--remote-debugging-port"),
]
GROUP_START = [
    re.compile(r"start_new_session\s*=\s*True"),
    re.compile(r"detached\s*:\s*true"),
    re.compile(r"setsid"),
]
GROUP_KILL = [
    re.compile(r"killpg\s*\("),
    re.compile(r"process\.kill\(\s*-"),
    re.compile(r"os\.kill\(\s*-\s*\w"),
]
SHARED_HELPER = [re.compile(r"browser_session"), re.compile(r"browser-session"),
                 re.compile(r"reaper\.mjs"), re.compile(r"from\s+['\"][^'\"]*reaper")]
# The published reference tags the browser's own command line and kills whatever still
# carries the tag, because a reparented orphan is in nobody's process group. A file that
# does that is reaping even though it never calls killpg.
MARKER_SWITCH = [re.compile(r"--[a-z0-9-]*reaper=")]
ANY_KILL = [re.compile(r"killpg\s*\("), re.compile(r"process\.kill\("),
            re.compile(r"\bpkill\b"), re.compile(r"SIGKILL"), re.compile(r"\.kill\(\s*\)")]


def files_under(root: str) -> list:
    found = []
    for base, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in names:
            if not name.endswith(SUFFIXES):
                continue
            path = os.path.join(base, name)
            rel = os.path.relpath(path, root)
            if rel.replace(os.sep, "/") in SKIP_FILES:
                continue
            found.append(path)
    return sorted(found)


def classify(text: str) -> dict:
    """What a file does about a browser: none, a leak, or a group teardown."""
    launches = [pattern.pattern for pattern in LAUNCH if pattern.search(text)]
    if not launches:
        return {"state": "no-browser"}
    starts = [pattern.pattern for pattern in GROUP_START if pattern.search(text)]
    kills = [pattern.pattern for pattern in GROUP_KILL if pattern.search(text)]
    tagged = any(pattern.search(text) for pattern in MARKER_SWITCH)
    any_kill = any(pattern.search(text) for pattern in ANY_KILL)
    helper = any(pattern.search(text) for pattern in SHARED_HELPER)
    if helper:
        return {"state": "reaped", "why": "uses the reference launcher"}
    if tagged and any_kill:
        return {"state": "reaped", "why": "tags the browser and kills what carries the tag"}
    if starts and kills:
        return {"state": "reaped", "why": "group start + group kill"}
    missing = []
    if not (tagged and any_kill):
        missing.append("nothing identifies this run's browser (no --*-reaper= tag) and no kill "
                       "of what it starts")
    if not (starts and kills):
        missing.append("no process-group start and kill either")
    return {"state": "leak", "why": "; ".join(missing)}


def scan(root: str) -> list:
    rows = []
    for path in files_under(root):
        try:
            with open(path, encoding="utf-8", errors="replace") as handle:
                text = handle.read()
        except OSError as exc:
            rows.append((path, {"state": "unreadable", "why": str(exc)}))
            continue
        rows.append((path, classify(text)))
    return rows


def report(root: str, rows: list, label: str) -> tuple:
    browsers = [(p, r) for p, r in rows if r["state"] in ("leak", "reaped")]
    leaks = [(p, r) for p, r in browsers if r["state"] == "leak"]
    reaped = [(p, r) for p, r in browsers if r["state"] == "reaped"]
    for path, row in leaks:
        print("LEAK    %s/%s: %s" % (label, os.path.relpath(path, root), row["why"]),
              file=sys.stderr)
    for path, row in browsers:
        if row["state"] == "reaped":
            print("ok      %s/%s: %s" % (label, os.path.relpath(path, root), row["why"]))
    print("%-14s %d file(s) start a browser, %d of them reap what they start; "
          "%d file(s) scanned, %d start no browser"
          % (label, len(browsers), len(reaped), len(rows), len(rows) - len(browsers)))
    return browsers, leaks, reaped


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", default=ROOT, help="tree to scan")
    ap.add_argument("--repos-dir", default="", help="also audit every clone under this directory")
    args = ap.parse_args(argv)

    total_leaks = 0
    rows = scan(os.path.abspath(args.root))
    _, leaks, _ = report(os.path.abspath(args.root), rows, os.path.basename(args.root.rstrip("/")))
    total_leaks += len(leaks)

    if args.repos_dir:
        for clone in sorted(glob.glob(os.path.join(args.repos_dir, "*"))):
            if not os.path.isdir(clone) or os.path.abspath(clone) == os.path.abspath(args.root):
                continue
            _, clone_leaks, _ = report(clone, scan(clone), os.path.basename(clone))
            total_leaks += len(clone_leaks)

    if total_leaks:
        print("%d file(s) start a browser and reap nothing. Give the browser a unique "
              "--*-reaper= tag and kill whatever still carries it in a finally, children first "
              "- scripts/browser_session.py and scripts/browser_session.mjs are the reference. "
              "A group kill alone misses a reparented orphan, which is the case that hangs the "
              "next lane." % total_leaks,
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
