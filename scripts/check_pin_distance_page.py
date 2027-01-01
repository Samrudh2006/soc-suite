#!/usr/bin/env python3
"""The page's pin distances are the record's, and every tool the hub prints figures for has one.

Two failures this guards against, and both are about a number nobody can check:

  * the page states a distance the record does not carry, or a stale one - the same fault as a
    page printing a figure no record supports, one level up;
  * a tool the hub prints figures for has no distance at all, so the reader of that row has a
    number with no date on it and no way to know how old the pinned commit is.

The record is console/pin-distance.json, written by build_console.py --write-distance from the
clones. This check needs no clone and no network, so it runs in a build that has neither.

Exit 0 every row on the page matches the record and every tool is covered, 1 a row disagrees or a
tool is missing, 3 there is no record to check against.
"""

from __future__ import annotations

import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INDEX = os.path.join(ROOT, "index.html")
FIGURES = os.path.join(ROOT, "figures.json")
RECORD = os.path.join(ROOT, "console", "pin-distance.json")
START = "<!-- pin-distance:start -->"
END = "<!-- pin-distance:end -->"


def main() -> int:
    if not os.path.exists(RECORD):
        print("cannot decide: there is no %s, so there is no distance record to compare the page "
              "with. Run python3 scripts/build_console.py --write-distance where the clones are."
              % os.path.relpath(RECORD, ROOT), file=sys.stderr)
        return 3
    record = json.load(open(RECORD, encoding="utf-8"))
    tools = record.get("tools") or {}
    measured = record.get("measured_at") or ""
    page = open(INDEX, encoding="utf-8").read()
    start, end = page.find(START), page.find(END)
    if start < 0 or end < start:
        print("FAIL the page has no pin-distance block, so no distance is stated anywhere on it",
              file=sys.stderr)
        return 1
    block = page[start:end]
    failures = 0
    stated = 0
    if not measured or measured not in block:
        print("FAIL the block does not carry the date it was measured (%r), so the distances are "
              "claims about a moving target with no date on them" % measured, file=sys.stderr)
        failures += 1
    for tool in sorted(tools):
        row = tools[tool]
        match = re.search(r'<tr data-tool="%s">(.*?)</tr>' % re.escape(tool), block, re.S)
        if not match:
            print("FAIL %s is in the record and has no row on the page" % tool, file=sys.stderr)
            failures += 1
            continue
        stated += 1
        commits = row.get("commits")
        if commits is None:
            continue
        if commits == 0:
            want = "at origin/main"
        else:
            want = "%d commit%s behind" % (commits, "" if commits == 1 else "s")
        if want not in match.group(1):
            print("FAIL %s: the record says %r and the page's row does not state it"
                  % (tool, want), file=sys.stderr)
            failures += 1
        days = row.get("days")
        if days and ("%d day%s" % (days, "" if days == 1 else "s")) not in match.group(1):
            print("FAIL %s: the record says the pin is %d day(s) behind and the page's row does "
                  "not state it" % (tool, days), file=sys.stderr)
            failures += 1
    printed = set()
    try:
        printed = set(json.load(open(FIGURES, encoding="utf-8")).get("tools") or {})
    except (OSError, ValueError):
        print("cannot decide: figures.json could not be read, so the set of tools the hub prints "
              "figures for is unknown", file=sys.stderr)
        return 3
    missing = sorted(printed - set(tools))
    if missing:
        print("FAIL %d tool(s) the hub prints figures for carry no distance: %s"
              % (len(missing), ", ".join(missing)), file=sys.stderr)
        failures += 1
    if failures:
        return 1
    print("pin distance: %d tool(s) stated on the page, measured at %s, and every one of the %d "
          "tool(s) the hub prints figures for has a distance" % (stated, measured, len(printed)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
