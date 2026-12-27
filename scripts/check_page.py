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



# --- every figure on the page must be one figures.json produces -----------------
# The window check above proves the figures it can pair with a label. This proves
# there is no other figure: any number a reader can see comes out of figures.json,
# or is named here with the reason it is not a measurement.

TOKEN = re.compile(r"(?<![\w.])[-+]?\d[\d,]*(?:\.\d+)?%?(?![\w])")

ALLOWED = {
    "5": "a count of tools in a sentence, not a measurement",
    "40": "an illustrative percentage in the sakshi description, not a measurement",
    "1,026,289": "stated in the page prose; figures.json does not carry it yet - debt, not a "
                 "measurement of this hub",
}


def _numbers(obj, out: list) -> list:
    if isinstance(obj, dict):
        for value in obj.values():
            _numbers(value, out)
    elif isinstance(obj, list):
        for value in obj:
            _numbers(value, out)
    elif isinstance(obj, str):
        for found in TOKEN.finditer(obj):
            out.append(found.group(0))
    elif isinstance(obj, bool):
        pass
    elif isinstance(obj, (int, float)):
        out.append(obj)
    return out


def _rendered(value) -> set:
    forms = set()
    if isinstance(value, float):
        for places in (0, 1, 2, 3, 4):
            forms.add("%.*f" % (places, value))
            forms.add("%.*f" % (places, 100 * value))
        if abs(value - round(value)) < 1e-9:
            forms.add(str(int(round(value))))
            forms.add("{:,}".format(int(round(value))))
    elif isinstance(value, int):
        forms.add(str(value))
        forms.add("{:,}".format(value))
    elif isinstance(value, str):
        forms.add(value.replace(",", "").rstrip("%"))
    return forms


def unaccounted_figures(text: str) -> list:
    values: list = []
    _numbers(json.load(open(FIGURES, encoding="utf-8")), values)
    accounted = set()
    for value in values:
        accounted |= _rendered(value)
    accounted = {v.replace(",", "").rstrip("%") for v in accounted}
    allowed = {k.replace(",", "").rstrip("%") for k in ALLOWED}
    missing = []
    for match in TOKEN.finditer(text):
        raw = match.group(0)
        if raw.replace(",", "").rstrip("%") in accounted or raw.replace(",", "").rstrip("%") in allowed:
            continue
        if raw not in missing:
            missing.append(raw)
    return missing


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

    checks += 1
    for figure in unaccounted_figures(text):
        failures.append("the page states %r and figures.json does not produce it; record it or "
                        "take it off the page" % figure)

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
