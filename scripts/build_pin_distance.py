#!/usr/bin/env python3
"""State on the hub how far each pin sits behind its tool, and when that was measured.

The gate compares the hub with the commit it names. This is the other half of that split: a
reader who sees "pinned at b28709e, 226 commits behind origin/main, measured 2027-01-01" learns
more than a red build learns, and the hub stops being blocked by work it does not own.

The numbers come from console/pin-distance.json, which build_console.py --write-distance writes
from the clones, because a build has no clone to count from. This script only renders them, into
one block between markers, so a rerun replaces the block instead of appending a second copy: the
figure notes on this page once grew five copies of themselves because the renderer asked whether
a note was present and never whether it was present once.

    python3 scripts/build_pin_distance.py            # write the block into index.html
    python3 scripts/build_pin_distance.py --check    # fail when the page does not match the record
"""

from __future__ import annotations

import argparse
import html
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INDEX = os.path.join(ROOT, "index.html")
RECORD = os.path.join(ROOT, "console", "pin-distance.json")
START = "<!-- pin-distance:start -->"
END = "<!-- pin-distance:end -->"
ANCHOR = '<div class="wrap"><section id="limits">'


def read_record(path: str = RECORD) -> dict:
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def state_of(row: dict) -> str:
    commits = row.get("commits")
    if commits is None:
        return "not measured here (%s)" % (row.get("unreadable") or "no count was taken")
    if commits == 0:
        state = "at origin/main"
    else:
        state = "%d commit%s behind" % (commits, "" if commits == 1 else "s")
    days = row.get("days")
    if days:
        state += ", %d day%s" % (days, "" if days == 1 else "s")
    return state


def block(record: dict) -> str:
    rows = []
    tools = record.get("tools") or {}
    for tool in sorted(tools):
        row = tools[tool]
        rows.append('<tr data-tool="%s"><td>%s</td><td class="mono">%s</td>'
                    '<td class="mono">%s</td><td>%s</td></tr>'
                    % (html.escape(tool), html.escape(tool),
                       html.escape((row.get("pin") or "")[:7]),
                       html.escape((row.get("head") or "?")[:7]),
                       html.escape(state_of(row))))
    measured = record.get("measured_at") or "an unstated time"
    return "\n".join([
        START,
        '<div class="wrap"><section id="pin-distance">',
        '<p class="k">how old each number is</p>',
        '<h2>Every figure above is read at the commit this page pins, and this is how far that '
        'commit sits behind its tool.</h2>',
        '<p class="lede">A pin is a commit, not a moving target. The distance below is counted '
        "against each tool's origin/main and measured at %s. A tool whose pin is its own head "
        "reads zero. This page prints the pinned number, which is honest while the distance is "
        'stated beside it, and the date is part of the statement: a distance without one is a '
        'claim about a moving target that a reader cannot date.</p>' % html.escape(measured),
        '<table><thead><tr><th>Tool</th><th>Pin</th><th>Tool head</th><th>Distance</th>'
        '</tr></thead><tbody>',
        *rows,
        '</tbody></table>',
        '</section></div>',
        END,
    ])


def apply(page: str, text: str) -> str:
    """Replace the block between the markers, or insert it before the limits section."""
    start = page.find(START)
    end = page.find(END)
    if start >= 0 and end > start:
        return page[:start] + text + page[end + len(END):]
    anchor = page.find(ANCHOR)
    if anchor < 0:
        raise SystemExit("build_pin_distance: index.html has neither the markers nor the limits "
                         "section, so there is nowhere to state the distance")
    return page[:anchor] + text + "\n\n" + page[anchor:]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true",
                        help="compare the page with the record instead of writing")
    args = parser.parse_args(argv)
    if not os.path.exists(RECORD):
        print("cannot decide: there is no %s, so no distance has been measured and the page "
              "cannot state one. Run python3 scripts/build_console.py --write-distance where the "
              "clones are." % os.path.relpath(RECORD, ROOT), file=sys.stderr)
        return 3
    record = read_record()
    text = block(record)
    page = open(INDEX, encoding="utf-8").read()
    if args.check:
        if text not in page:
            print("index.html does not state the pin distances the record carries; run "
                  "python3 scripts/build_pin_distance.py", file=sys.stderr)
            return 1
        print("pin distance: the page states %d tool(s) measured at %s, and every one matches "
              "the record" % (len(record.get("tools") or {}), record.get("measured_at")))
        return 0
    new = apply(page, text)
    if new != page:
        from atomic_io import write_text
        write_text(INDEX, new)
    print("stated %d pin distance(s) measured at %s in index.html"
          % (len(record.get("tools") or {}), record.get("measured_at")))
    return 0


if __name__ == "__main__":
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    sys.exit(main())
