#!/usr/bin/env python3
"""Fail when the hub's prose tool count disagrees with the table it describes.

The landing page said "twelve tools" in six places while its own table listed sixteen, on the
front page of the whole suite. A count that is written down drifts; a count that is compared
cannot. This reads the number out of the prose, counts the table rows that name a tool
figures.json carries, and fails when they differ.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORDS = {w: i for i, w in enumerate(
    "zero one two three four five six seven eight nine ten eleven twelve thirteen fourteen "
    "fifteen sixteen seventeen eighteen nineteen twenty".split())}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", default=ROOT)
    args = ap.parse_args(argv)
    page = os.path.join(args.root, "index.html")
    figures = os.path.join(args.root, "figures.json")
    if not (os.path.isfile(page) and os.path.isfile(figures)):
        # A tree with no page has no count to compare, and saying so while exiting 0 is the fault
        # check_no_silent_skips.py exists for: a sweep reports it as a pass over a count nothing
        # measured. This guard is pointed at other repositories with --root, so the branch is
        # reachable in normal use.
        missing = [name for name in ("index.html", "figures.json")
                   if not os.path.isfile(os.path.join(args.root, name))]
        print("cannot decide: no %s under %s, so the hub's count was not compared with its table"
              % (" or ".join(missing), args.root))
        return 3
    html = open(page, encoding="utf-8").read()
    tools = {name.lower() for name in json.load(open(figures, encoding="utf-8"))["tools"]}
    table = re.search(r'<table class="hub".*?</table>', html, re.S)
    if table is None:
        print("  - CANNOT DECIDE: no hub table on the page, so no count to compare")
        return 1
    rows = re.findall(r"<tr[^>]*>(.*?)</tr>", table.group(0), re.S)
    named = [r for r in rows
             if re.sub(r"<[^>]+>", "", r.split("</td>")[0]).strip().lower() in tools]
    stated = {WORDS[w] for w in re.findall(r"\b([a-z]+) tools\b", html.lower()) if w in WORDS}
    checked = len(named) + len(stated)
    if not stated:
        print("  - CANNOT DECIDE: the page states no tool count in words")
        return 1
    if stated != {len(named)}:
        print("  - MISCOUNT the page says %s tool(s) and its table names %d: %s"
              % ("/".join(str(n) for n in sorted(stated)), len(named),
                 ", ".join(sorted(re.sub(r"<[^>]+>", "", r.split("</td>")[0]).strip()
                                  for r in named))))
        return 1
    print("%d table row(s) naming a tool, %d stated count(s), both say %d"
          % (len(named), len(stated), len(named)))
    return 0 if checked else 1


if __name__ == "__main__":
    raise SystemExit(main())
