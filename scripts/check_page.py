#!/usr/bin/env python3
"""Every figure the hub shows a reader must be the one figures.json carries.

scripts/sync_figures.py keeps the structured data honest: it rewrites and checks every
JSON-LD value against figures.json. That is not what a reader sees. The stat strip and
the per-tool tables are hand-written HTML, and a number there can drift while the JSON-LD
stays right, so this checks the visible page: each figure's label must appear, and the
value that follows it must be the value figures.json records.

    python3 scripts/check_page.py [--page PATH]
"""

from __future__ import annotations

import html
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "index.html")
FIGURES = os.path.join(ROOT, "figures.json")
WINDOW = 45


def visible(page: str) -> str:
    page = re.sub(r"<script\b.*?</script>", " ", page, flags=re.S | re.I)
    page = re.sub(r"<style\b.*?</style>", " ", page, flags=re.S | re.I)
    page = re.sub(r"<[^>]+>", " ", page)
    return re.sub(r"\s+", " ", html.unescape(page))


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    page_path = PAGE
    if argv[:1] == ["--page"] and len(argv) > 1:
        page_path = argv[1]
    text = visible(open(page_path, encoding="utf-8").read())
    figures = json.load(open(FIGURES, encoding="utf-8"))

    failures: list[str] = []
    weak: list[str] = []
    checks = 0
    for tool, data in sorted(figures.get("tools", {}).items()):
        for entry in data.get("jsonld", []):
            name = entry["name"]
            raw = str(entry["value"])
            # Some entries carry the figure plus its denominator in prose; the page shows
            # the figure. Compare on the leading token, and only on the whole string when
            # there is no leading number.
            token = re.match(r"[-+]?\d[\d,]*(?:\.\d+)?%?", raw)
            value = token.group(0) if token else raw
            checks += 1
            at = text.find(name)
            if at < 0:
                failures.append("%s: the page no longer shows the figure labelled %r" % (tool, name))
                continue
            # The page writes some figures before their label and some after it, so the
            # value has to sit within a short window on either side. A wide window would
            # let the next row's figure answer for this one.
            before = text[max(0, at - WINDOW):at]
            after = text[at + len(name):at + len(name) + WINDOW]
            checks += 1
            if value in before or value in after:
                continue
            # A few figures sit in a table column, so the label and its value are not
            # neighbours in the text: the header row is above and the cells are below.
            # Those are checked for presence on the page instead, and counted separately
            # so the weaker check is visible in the summary rather than hidden.
            if value in text:
                weak.append("%s: %r" % (tool, name))
                continue
            shown = re.sub(r"\s+", " ", (before[-30:] + " | " + after[:30])).strip()
            failures.append("%s: %r sits between %r and figures.json records %r"
                            % (tool, name, shown, value))

    for failure in failures:
        print("FAIL " + failure)
    if failures:
        print("%d of %d checks failed" % (len(failures), checks))
        return 1
    print("the visible figures match figures.json (%d checks, %d by presence only: %s)"
          % (checks, len(weak), ", ".join(weak) if weak else "none"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
