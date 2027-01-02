#!/usr/bin/env python3
"""Say on the row when its figures were last re-measured, beside the pin that says where from.

A pin answers "which commit were these numbers read at" and nothing answers "when was that
last checked". On 2026-12-31 the hub printed figures whose tools had moved days past their
pins, and the reader had no way to see the age of the claim: a green badge is not a date. So
each row carries one more fact, in the pin cell where the reader already looks for provenance:

    pinned 7528b9e · figures re-measured 2026-12-30

The date is derived, not typed: it is the newest commit that changed that tool's block in
figures.json, which is the commit that moved its pin or re-measured its numbers. A generator
that read the Actions API instead would need a token and a network at build time and would
make the page depend on a run it cannot see; this one reads the repository.

    python3 scripts/build_proofs.py --write    # write docs/figure-proofs.json and the pin cells
    python3 scripts/build_proofs.py --check    # fail when the page or the record is stale

Both run in the publish gate, so a row cannot carry a date the repository does not support.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys

try:
    import atomic_io
except ImportError:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import atomic_io

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIGURES = os.path.join(ROOT, "figures.json")
INDEX = os.path.join(ROOT, "index.html")
RECORD = os.path.join(ROOT, "docs", "figure-proofs.json")
SIBLING = os.environ.get("SOCSUITE_REPOS") or os.path.dirname(ROOT)

try:                                     # run as a script, or imported as a module
    from build_console import PIN_HOLD
except ImportError:                      # imported from the repository root
    import sys as _sys, os as _os
    _sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
    from build_console import PIN_HOLD

PIN = re.compile(r'<span class="pin">pinned ([0-9a-f]{7,40})([^<]*)</span>')
# What a pin cell may contain, and nothing else. check_page.py stops reading the cell as
# figures - it is provenance, not a measurement - and that is only safe if the cell's
# permitted shape is written down: otherwise it becomes a place numbers can live that no
# check reads, which is the same hole as a span nothing renders. So: the sha, optionally the
# hold wording the row already carried, optionally the derived date. A third thing fails.
CELL = re.compile(r'^pinned [0-9a-f]{7,40}'
                  r'(?:, holds at HEAD [0-9a-f]{7,40})?'
                  r'(?:, reproduced here with [^<]{1,80})?'
                  r'(?: &middot; figures re-measured \d{4}-\d{2}-\d{2})?'
                  r'(?: &middot; held since \d{4}-\d{2}-\d{2}: '
                  r'(?:(?!&middot;)[^<>]){1,240})?$')
SUFFIX = re.compile(r'\s*&middot;\s*figures re-measured \d{4}-\d{2}-\d{2}')
HOLD_TAIL = re.compile(r'\s*&middot;\s*held since \d{4}-\d{2}-\d{2}: [^<]*')
DOT = "&middot;"


def git(*args: str) -> str:
    # UTC, always. The date in a pin cell is derived from a commit's date, and a commit's date
    # formatted in the runner's own timezone is a different day on a runner in +0530 than on one
    # in UTC: pramana's cell was dated 2027-01-01 here and 2026-12-31 in CI from the same commit,
    # and the tests job failed on the difference. The zone is part of the measurement, so it is
    # fixed here rather than inherited.
    run = subprocess.run(["git", "-C", ROOT] + list(args), capture_output=True, text=True,
                         env=dict(os.environ, TZ="UTC"))
    return run.stdout if run.returncode == 0 else ""


def block_at(commit: str, tool: str):
    text = git("show", "%s:figures.json" % commit)
    try:
        return json.dumps(json.loads(text)["tools"].get(tool), sort_keys=True)
    except ValueError:
        return None


def last_changed(tools: dict) -> dict:
    """The newest commit that changed each tool's block, with its date."""
    history = [line.split("|") for line in git("log", "--format=%H|%cd",
                                               "--date=format-local:%Y-%m-%d", "--", "figures.json"
                                               ).splitlines() if "|" in line]
    out = {}
    for tool, spec in tools.items():
        current = json.dumps(spec, sort_keys=True)
        # The commit that INTRODUCED the block this tree carries: walk newest-first while the
        # block still matches, and keep the last one that matched. The earlier version stopped at
        # the first commit whose block differed, which is the commit BEFORE the change - so every
        # cell named the previous measurement and the page understated its own age. Measured
        # 2027-01-01: pramana's block changed at 7bc44c6 that morning and its cell still said
        # 2026-12-31, and the guard agreed with the generator, so nothing could see it.
        introduced = None
        for sha, day in history:
            if block_at(sha, tool) != current:
                break
            introduced = (sha, day)
        out[tool] = ({"commit": introduced[0], "proved_at": introduced[1]} if introduced
                     else {"commit": "", "proved_at": ""})
    return out


# There was a held_head() here that read the tool's origin/main out of whichever clone was at
# hand and printed ", holds at HEAD <sha>" only when it saw one. It was removed on 2027-01-01
# for the fault it caused: the committed page is generated wherever someone runs --write, and a
# clone that had not been fetched returned "", so the hold sentence vanished from a page that
# was then deployed. The live page at 13803ee said nothing about pramana's hold while CI's
# figures job reported it, which is the silence a hold exists to prevent. A sentence that
# depends on a clone's freshness cannot be the record of a hold: the hold is stated from
# PIN_HOLD, and the head is reported by check_figures_against_head.py, which runs with fresh
# clones and says when it cannot read one.


def rewrite(html: str, proofs: dict, tools: dict) -> tuple:
    """Put each row's date in its pin cell, once, and count what changed."""
    changed = 0
    for tool, spec in tools.items():
        pin = (spec.get("source") or {}).get("commit", "")
        proof = proofs.get(tool) or {}
        if not pin or not proof.get("proved_at"):
            continue
        want = "%s %s figures re-measured %s" % (pin[:7] if len(pin) > 7 else pin, DOT,
                                                 proof["proved_at"])
        for match in PIN.finditer(html):
            if not match.group(1).startswith(pin[:7]):
                continue
            head = match.group(2)
            bare = HOLD_TAIL.sub("", SUFFIX.sub("", head))
            hold = (PIN_HOLD or {}).get(tool) or {}
            # The hold sentence is derived every run, never carried over: a hub that serves an
            # older measurement without saying so is a stale number presented as current, and a
            # sentence left from a run when the pin really was behind states a hold that no
            # longer exists. It is derived from PIN_HOLD alone, so it is the same sentence in
            # every clone: a hold that only appears when the generator can see a moved head is a
            # hold the page can lose without anyone deciding to release it.
            tail = ""
            if hold:
                tail = (" %s held since %s: %s"
                        % (DOT, hold.get("held_since", "?"),
                           hold.get("page") or hold.get("reason", "?")))
            if bare.strip() in ("", "-"):
                rebuilt = ('<span class="pin">pinned %s %s figures re-measured %s%s</span>'
                           % (match.group(1), DOT, proof["proved_at"], tail))
            else:
                rebuilt = ('<span class="pin">pinned %s%s %s figures re-measured %s%s</span>'
                           % (match.group(1), bare, DOT, proof["proved_at"], tail))
            if rebuilt != match.group(0):
                html = html[:match.start()] + rebuilt + html[match.end():]
                changed += 1
            break
    return html, changed


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args(argv)
    if not (args.write or args.check):
        ap.error("pass --write or --check")

    # A cell's date is the commit that introduced the block this tree carries, so a block that is
    # not committed yet has no such commit: the walk below would date the cell from the PREVIOUS
    # measurement, the landing would carry a date that the next reader recomputes differently, and
    # the page would go red one landing later for a reason nobody can reproduce on their laptop.
    # Measured 2027-01-02: a68385e moved ioctrace's and kavacham's blocks, the cells were written
    # before the commit existed, and the pages job failed on exactly those two cells.
    if args.write and subprocess.run(["git", "-C", ROOT, "diff", "--quiet", "HEAD", "--",
                                      "figures.json"]).returncode != 0:
        print("cannot decide: figures.json has changes that are not committed, so the commit that "
              "introduced a tool's block does not exist yet. Land the block, then run "
              "scripts/build_proofs.py --write to date the cells.")
        return 3
    if git("rev-parse", "--is-shallow-repository").strip() == "true":
        # A guard that reads history must refuse a shallow clone outright. In one it can see a
        # single commit, so "the commit that last changed this tool's block" is that commit for
        # every tool, every cell collapses to one date, and the record it derives disagrees with
        # the committed one - which then reads as a stale page and takes check_guards_fail down
        # with it ("exits 1 on an untouched tree"). It says so and exits 3 instead.
        print("cannot decide: this clone is shallow, so the commit that last changed each tool's "
              "block is not in it and every date it could derive would be the same commit. Fetch "
              "the full history (git fetch --unshallow, or actions/checkout with fetch-depth: 0) "
              "and run again", file=sys.stderr)
        return 3

    tools = json.load(open(FIGURES, encoding="utf-8"))["tools"]
    proofs = last_changed(tools)
    html = open(INDEX, encoding="utf-8").read()
    rebuilt, changed = rewrite(html, proofs, tools)
    record_now = json.load(open(RECORD, encoding="utf-8")) if os.path.exists(RECORD) else {}

    if args.check:
        problems = []
        for cell in re.findall(r'<span class="pin">(.*?)</span>', html, re.S):
            if not CELL.match(cell.strip()):
                problems.append("a pin cell carries something a pin cell may not: %r - it may "
                                "carry the pin hash, a hold, and the derived date, and nothing "
                                "else, because check_page.py does not read it as figures"
                                % cell.strip()[:120])
        if record_now != proofs:
            problems.append("docs/figure-proofs.json is not what the history says; "
                            "run scripts/build_proofs.py --write")
        if changed:
            problems.append("%d pin cell(s) do not carry the date and the hold their record "
                            "states; run scripts/build_proofs.py --write" % changed)
        for problem in problems:
            print("FAIL %s" % problem, file=sys.stderr)
        if problems:
            return 1
        print("every pin cell carries the date and the hold its record states")
        return 0

    atomic_io.write_text(RECORD, json.dumps(proofs, indent=1, sort_keys=True) + "\n")
    atomic_io.write_text(INDEX, rebuilt)
    print("wrote %d proof(s) to docs/figure-proofs.json and dated %d pin cell(s)"
          % (len(proofs), changed))
    return 0


if __name__ == "__main__":
    sys.exit(main())
