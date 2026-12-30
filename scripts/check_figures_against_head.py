#!/usr/bin/env python3
"""Every figure on the hub equals the record at the tool's HEAD, or the row says it does not.

A pin that resolves is not a good pin. On 2026-12-30 every one of the sixteen pins was behind
its tool, and three rows disagreed with the record at HEAD while nothing noticed: dangle
printed a `65/66` pair from before a provider entry existed, loghawk printed 1.7 where the tool
says 1.8, and beaconhunter's alias had lost a word. The pin compares each tool's facts page as
it was when it was pinned, which is a different question - so a number can be right at the pin
and stale in the world, and the hub is the surface that shows it to a stranger.

    python3 scripts/check_figures_against_head.py

A differing value is a failure, unless the tool is held: a hold is the written record of "the
hub keeps the pinned number on purpose", and it prints as a line with its reason rather than as
a red build - the same split the live check uses. A figure the record at HEAD does not carry is
reported, not failed: the hub may print a number the tool stopped publishing, which is a
decision for a person rather than for a guard.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIGURES = os.path.join(ROOT, "figures.json")
REPOS = os.environ.get("SOCSUITE_REPOS") or os.path.dirname(ROOT)

RECORD_PATHS = ("results/figures.json", "docs/figures.json", "figures.json",
                "docs/data/figures.json")


def git(repo: str, *args: str) -> str:
    out = subprocess.run(["git", "-C", repo] + list(args), capture_output=True, text=True)
    return out.stdout if out.returncode == 0 else ""


def repo_for(tool: str) -> str | None:
    path = os.path.join(REPOS, tool)
    if os.path.isdir(path):
        return path
    try:
        names = sorted(os.listdir(REPOS))
    except OSError:
        return None
    for name in names:
        if name.lower() == tool.lower() and os.path.isdir(os.path.join(REPOS, name)):
            return os.path.join(REPOS, name)
    return None


def norm(value: str) -> str:
    return re.sub(r"[^0-9a-z%.]", "", str(value).lower())


def numbers(value) -> set:
    return {float(n) for n in re.findall(r"\d+(?:\.\d+)?", str(value).replace(",", ""))}


def agrees(hub: str, record: str) -> bool:
    """Does the record's number appear in the row's value?

    The hub states a figure with its denominator and its unit ("37 of 66 (0.5606)", "10.4%",
    "2,161 ms"); the record states the number alone ("37", "0.1042", "2,161.4"). Equality would
    call every one of those a disagreement, so the test is whether each of the record's numbers
    is in the row - allowing the one scale the suite uses, a fraction against a percentage.
    """
    if norm(hub) == norm(record):
        return True
    want = numbers(record)
    have = numbers(hub)
    if not want:
        return False
    for number in want:
        if number in have:
            continue
        if round(number * 100, 4) in have or round(number / 100, 4) in have:
            continue
        # 2,161.4 in the record against 2,161 ms in the row: the row rounds, the record does not
        if any(abs(number - h) < 0.5 and h == int(h) for h in have):
            continue
        # 0.1042 in the record against 10.4% in the row: the row rounds the percentage to one
        # decimal place, so equality on the scaled number is too strict by exactly that rounding
        if any(abs(round(number * 100, 6) - h) <= 0.05 for h in have):
            continue
        # "50 attack probes plus 6 controls" in the row against 56 in the record: the row states
        # the parts where the record states their total
        if have and abs(sum(have) - number) <= 0.05:
            continue
        return False
    return True


def record_at_head(tool: str) -> tuple:
    repo = repo_for(tool)
    if not repo:
        return None, None
    head = git(repo, "rev-parse", "origin/main").strip() or git(repo, "rev-parse", "HEAD").strip()
    if not head:
        return None, None
    for path in RECORD_PATHS:
        raw = git(repo, "show", "%s:%s" % (head, path))
        if raw:
            try:
                return json.loads(raw), head
            except ValueError:
                continue
    return None, head


def main() -> int:
    from build_console import PIN_HOLD
    doc = json.load(open(FIGURES, encoding="utf-8"))["tools"]
    failures = 0
    held = 0
    unrecorded = 0
    for tool, spec in doc.items():
        record, head = record_at_head(tool)
        if record is None:
            print("%s: no figure record at HEAD%s" % (tool, "" if head else " (no clone here)"))
            unrecorded += 1
            continue
        entries = record.get("figures") or []
        by_alias = {e.get("hub_name"): e for e in entries if e.get("hub_name")}
        for figure in spec.get("jsonld") or []:
            entry = by_alias.get(figure["name"])
            if entry is None:
                same = [e for e in entries if norm(e.get("value", "")) == norm(figure["value"])]
                entry = same[0] if len(same) == 1 else None
            if entry is None:
                print("no record at HEAD for %s %r" % (tool, figure["name"]))
                unrecorded += 1
                continue
            if agrees(figure["value"], entry.get("value", "")):
                continue
            hold = PIN_HOLD.get(tool)
            if hold:
                held += 1
                print("held    %s %r: the hub prints %r, the record at %s says %r - held since "
                      "%s; releases when %s"
                      % (tool, figure["name"], figure["value"], head[:7], entry.get("value"),
                         hold.get("held_since", "?"), hold.get("unblocked_by", "?")))
            else:
                failures += 1
                print("FAIL %s %r: the hub prints %r and the record at %s says %r"
                      % (tool, figure["name"], figure["value"], head[:7], entry.get("value")),
                      file=sys.stderr)
    print("%d figure(s) held against a differing record, %d with no record at HEAD"
          % (held, unrecorded))
    if failures:
        print("%d figure(s) disagree with the tool's HEAD" % failures, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    sys.exit(main())
