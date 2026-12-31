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
from decimal import Decimal, ROUND_HALF_UP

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


# The bridges this comparison may make, and nothing else. Each one answers a question the
# hub's phrasing raises - the hub prints a percentage where the record prints a fraction, and
# prints the parts of a total where the record prints the total - and each is written down here
# so the list can be read, argued with and kept short.
#
#   exact            the same number at the same scale
#   rounded          the hub prints the record's number rounded to the decimals it shows
#                    (2,161 in the row against 2,161.4 in the record; 10.4% against 0.1042)
#   percent-fraction the row prints a percentage and the record a fraction under 1
#                    (1.8% against 0.0179 - the row rounds 1.79 to one decimal, so this bridge
#                    carries the rounding too, and refuses 0.0185, which would round to 1.9)
#   parts-total      the row prints the parts of a total joined by plus/and, the record the
#                    total (50 attack probes plus 6 controls against 56)
#
# The point of writing them down is what happens off the list: a value the bridges cannot
# account for is a disagreement. A bridge wide enough to accept anything saves a false red and
# loses the guard.
BRIDGES = ("exact", "rounded", "percent-fraction", "parts-total")
CONNECTIVE = re.compile(r"\b(?:plus|and|with)\b|\+", re.I)


def _places(number: float) -> int:
    """The decimals a number is printed with, so rounding can be checked at that precision."""
    text = repr(float(number))
    if "." not in text:
        return 0
    return len(text.split(".")[1].rstrip("0"))


def _round(number: float, places: int) -> float:
    return float(Decimal(repr(number)).quantize(Decimal(1).scaleb(-places), rounding=ROUND_HALF_UP))


def _percent(number: float) -> float:
    """Scale a fraction to a percentage in decimal, so 0.0185 becomes 1.85 and not 1.8499..."""
    return float(Decimal(repr(float(number))) * 100)


def bridge(hub, record) -> str | None:
    """The name of the bridge that makes the two values agree, or None if none does."""
    if norm(hub) == norm(record):
        return "exact"
    want, have = numbers(record), numbers(hub)
    if not want:
        return None
    used = "exact"
    for number in want:
        if number in have:
            continue
        if any(_round(number, _places(h)) == h for h in have):
            used = "rounded"
            continue
        if "%" in str(hub) and number < 1 and any(
                _round(_percent(number), _places(h)) == h for h in have):
            used = "percent-fraction"
            continue
        if CONNECTIVE.search(str(hub)) and have and abs(sum(have) - number) < 1e-9:
            used = "parts-total"
            continue
        return None
    return used


def agrees(hub, record) -> bool:
    return bridge(hub, record) is not None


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


def clone_behind(repo: str | None, head: str | None, pin: str) -> bool:
    """Does the local clone's origin/main fail to contain the commit the hub pins?

    No fetch here on purpose: a guard that makes a network call has a result that depends on
    the network, and a red build caused by a flaky fetch is a red people learn to ignore. When
    the clone cannot see the pin, the comparison is not made and the line says so, naming both
    shas - honest, and it points at the remedy (`git fetch`) rather than reading as a gap in the
    tool's record.
    """
    if not repo or not head:
        return False
    # the clone can compare only if it holds the pinned commit; a head ahead of the pin is
    # normal (that is what a stale pin looks like) and is exactly what this guard is for
    out = subprocess.run(["git", "-C", repo, "merge-base", "--is-ancestor", pin, head],
                         capture_output=True, text=True)
    return out.returncode != 0


def entry_for(entries: list, figure: dict) -> dict | None:
    """The record entry for a hub row: by hub_name, then by the record's own name, then by value.

    The same ladder collect_figure_notes uses, and for the same reason: overmatch's record
    dropped its hub_names between two heads, and every one of its five rows read as unrecorded
    until the name step existed - a matching fault that looked like a gap in the tool.
    """
    for e in entries:
        if e.get("hub_name") and e["hub_name"] == figure["name"]:
            return e
    for e in entries:
        if e.get("name") == figure["name"]:
            return e
    same = [e for e in entries if norm(e.get("value", "")) == norm(figure["value"])]
    return same[0] if len(same) == 1 else None


def hold_line(tool: str, head: str, compared: bool) -> tuple:
    """The line a held pin gets when no figure of it printed one, and whether it is a refusal.

    A held pin that printed no held line is not the same as a held pin that is fine. On
    2027-01-01 pramana's hold printed nothing at all here: the clone's origin/main was the pin,
    every figure agreed, and the summary read "0 figure(s) held" - so the one check that could
    see the hold said there was none. The page was silent for the same reason. Two things a
    held pin can mean when it printed no line: the record at HEAD states the same figures, so
    the hold has nothing left to hold and should be released (a note, exit 0); or no figure of
    it was compared at all, so the hold was never read (a refusal, exit 3).
    """
    if compared:
        return ("held    %s: the record at %s states the figures the hub prints, so the hold has "
                "nothing left to hold; re-pin to %s and release it"
                % (tool, (head or "?")[:7], (head or "?")[:7]), False)
    return ("cannot decide: %s is held and no figure of it was compared here (%s), so the hold was "
            "not read; the page states it and this check cannot say whether it is still needed"
            % (tool, head or "no clone at HEAD"), True)


def main() -> int:
    from build_console import PIN_HOLD
    doc = json.load(open(FIGURES, encoding="utf-8"))["tools"]
    failures = 0
    held = 0
    unrecorded = 0
    holds = PIN_HOLD or {}
    # A directory that exists and is empty looks exactly like a correct one to a check that only
    # counts what it found. On 2027-01-01 land.json pointed SOCSUITE_REPOS at /tmp, which holds
    # no clone of any tool, so every tool reported "no clone here", the guard compared nothing,
    # and it exited 0 on every landing through that gate - the guard for a stale number was the
    # guard the gate had switched off. Zero clones where clones are expected is not a pass.
    if not any(repo_for(tool) for tool in doc):
        print("cannot decide: no clone of any tool is under %s, so no figure was compared with a "
              "HEAD and a green line here would say only that the directory was empty. Point "
              "SOCSUITE_REPOS at the clones (the publish gate clones all sixteen)." % REPOS,
              file=sys.stderr)
        return 3
    compared: set = set()      # a figure of this tool was read at HEAD and bridged
    differed: set = set()      # a held line was printed for it
    seen: dict = {}            # the head this clone has, per tool
    why: dict = {}             # why no comparison was made, per tool
    for tool, spec in doc.items():
        record, head = record_at_head(tool)
        seen[tool] = head
        pin = (spec.get("source") or {}).get("commit", "")
        if pin and clone_behind(repo_for(tool), head, pin):
            print("%s: the local clone's origin/main (%s) is behind the pin (%s), so the "
                  "comparison cannot be made here; fetch the clone to compare"
                  % (tool, head[:7] if head else "?", pin[:7]))
            why[tool] = ("the clone's origin/main (%s) is behind the pin (%s)"
                         % (head[:7] if head else "?", pin[:7]))
            unrecorded += 1
            continue
        if record is None:
            print("%s: no figure record at HEAD%s" % (tool, "" if head else " (no clone here)"))
            why[tool] = ("there is no figure record at the clone's HEAD" if head
                         else "there is no clone here")
            unrecorded += 1
            continue
        entries = record.get("figures") or []
        for figure in spec.get("jsonld") or []:
            entry = entry_for(entries, figure)
            if entry is None:
                print("no record at HEAD for %s %r" % (tool, figure["name"]))
                unrecorded += 1
                continue
            compared.add(tool)
            if agrees(figure["value"], entry.get("value", "")):
                continue
            hold = PIN_HOLD.get(tool)
            if hold:
                differed.add(tool)
                held += 1
                print("held    %s %r: the hub prints %r, the record at %s says %r - held since "
                      "%s; releases when %s"
                      % (tool, figure["name"], figure["value"], head[:7], entry.get("value"),
                         hold.get("held_since", "?"), hold.get("unblocked_by", "?")))
            else:
                failures += 1
                source = spec.get("source") or {}
                print("FAIL %s %r: the hub prints %r and the record at %s says %r"
                      % (tool, figure["name"], figure["value"], head[:7], entry.get("value")),
                      file=sys.stderr)
                # The remedy, in this check's own words. A gate that says only "disagree" sends the
                # next person to rediscover which of four generators and two commands a pin move
                # needs; on 2026-12-31 that rediscovery was the whole evening.
                print("     remedy: %s states %r at %s in %s. Move the pin and re-measure:\n"
                      "       python3 scripts/move_pin.py %s %s\n"
                      "       then set this row's value in figures.json to what that file states, and run\n"
                      "       python3 scripts/collect_figure_notes.py && python3 scripts/sync_figures.py --write\n"
                      "       before re-running this check"
                      % (source.get("repo", tool), entry.get("value"), head[:7],
                         source.get("path", "its record"), tool, head),
                      file=sys.stderr)
    cannot = 0
    for tool in sorted(holds):
        if tool in differed:
            continue
        line, refusal = hold_line(tool, seen.get(tool) or "", tool in compared)
        print(line, file=sys.stderr if refusal else sys.stdout)
        cannot += 1 if refusal else 0
    print("%d figure(s) held against a differing record, %d with no record at HEAD"
          % (held, unrecorded))
    if failures:
        print("%d figure(s) disagree with the tool's HEAD" % failures, file=sys.stderr)
        return 1
    if cannot:
        print("%d held pin(s) could not be read here, so their holds are unverified"
              % cannot, file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    sys.exit(main())
