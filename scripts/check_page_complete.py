#!/usr/bin/env python3
"""Every generated page on disk is a whole page, not a prefix of one.

On 2026-12-30 beaconhunter found its docs/index.html at 0 bytes after a run was killed
between the truncate and the fill, and measured the class: with a plain open(path, "w") an
interrupted write leaves a prefix of the new text (5 of 5 rounds), and through
scripts/atomic_io.py it is intact (5 of 5). A sweep of fifteen repositories found 45 in-place
page writers across thirteen of them; this repository had nine.

The state that ships is not the empty file - that is obviously broken. It is the page that
still draws its header and has lost its footer and its console script: plausible, wrong, and
green until someone reads it.

So the pages are checked for being pages:

  - an HTML page ends with </html> and is above its size floor
  - a JSON page parses and is above its size floor (a truncated JSON is a page with no data)
  - README.md ends with a newline and is above its size floor

and every script the gate runs that writes one of them goes through scripts/atomic_io.py.

    python3 scripts/check_page_complete.py

What this does not cover, said rather than assumed: a page truncated in the middle that still
ends with </html> passes - the floor is a floor, not a shape. And the writer list is written
out by hand; a new writer nobody adds to it is not checked, which is why every entry here is
one the gate actually runs and the list prints on every run.
"""

from __future__ import annotations

import glob
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# A floor per page, not one number for all of them: a floor high enough to catch a 40 KB page
# that lost its tail would fail a genuinely small page, and one low enough to pass that page
# catches nothing. These are set well under what the generator writes today and well above
# what a partial write leaves.
FLOORS = {
    "index.html": 20000,
    "docs.html": 20000,
    "facts.html": 4000,
    "coverage.html": 4000,
    "console.html": 2000,
    "README.md": 10000,
    "results/figures.json": 2000,
    "console/engines/manifest.json": 500,
    "console/PROVEN.json": 500,
    "console/pin-holds.json": 200,
}

# Every script the gate runs that writes a tracked page or a record the pages read.
WRITERS = [
    "scripts/build_console.py",
    "scripts/build_coverage.py",
    "scripts/build_docs.py",
    "scripts/build_reports.py",
    "scripts/move_pin.py",
    "scripts/recover_report_prose.py",
    "scripts/stamp_build.py",
    "scripts/sync_figures.py",
]


def pages(root: str = ROOT) -> list:
    """The tracked pages that exist in this checkout, with any other HTML under docs/."""
    found = []
    for rel in FLOORS:
        path = os.path.join(root, rel)
        if os.path.exists(path):
            found.append(path)
    for path in sorted(glob.glob(os.path.join(root, "docs", "*.html"))):
        if path not in found:
            found.append(path)
    return found


def problems(root: str = ROOT) -> list:
    found = []
    for path in pages(root):
        rel = os.path.relpath(path, root)
        size = os.path.getsize(path)
        floor = FLOORS.get(rel, 512)
        if size < floor:
            found.append("%s is %d bytes and its floor is %d: a page that small is a truncated "
                         "write, not a page. Regenerate it rather than editing it."
                         % (rel, size, floor))
            continue
        if rel.endswith(".html"):
            with open(path, encoding="utf-8", errors="replace") as handle:
                tail = handle.read()[-400:].rstrip()
            if not tail.endswith("</html>"):
                found.append("%s does not end with </html>: it was written as a prefix. "
                             "Regenerate it rather than editing it." % rel)
        elif rel.endswith(".json"):
            try:
                with open(path, encoding="utf-8") as handle:
                    json.load(handle)
            except ValueError as exc:
                found.append("%s does not parse: %s" % (rel, exc))
        else:
            with open(path, "rb") as handle:
                if not handle.read().endswith(b"\n"):
                    found.append("%s does not end with a newline: the tail of it is missing" % rel)
    for name in WRITERS:
        path = os.path.join(root, name)
        if not os.path.exists(path):
            found.append("%s is named as a page writer and is not there" % name)
            continue
        with open(path, encoding="utf-8") as handle:
            source = handle.read()
        if "atomic_io.write_text" not in source:
            found.append("%s writes a tracked page without atomic_io.write_text, so a kill "
                         "mid-write leaves a prefix of the new page in place of the old one" % name)
    return found


def main() -> int:
    found = problems()
    if found:
        for line in found:
            print("FAIL %s" % line, file=sys.stderr)
        return 1
    print("ok   %d page(s) complete, %d writer(s) go through atomic_io"
          % (len(pages()), len(WRITERS)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
