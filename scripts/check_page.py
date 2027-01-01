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
    # The pin cell is provenance, not a measurement: a commit sha, the date the figures were
    # last re-measured, a hold, and sometimes the command that reproduces them. Its sha is
    # checked by pin_problems(), its date and its permitted shape by build_proofs.py --check.
    # What must NOT happen is the whole cell leaving the number scan - that would make it a
    # place numbers can live that no check reads. So the known provenance tokens are scrubbed
    # and everything else in the cell is still read as a figure, which is what caught the day
    # the date first appeared ("the page states '30' and figures.json does not produce it").
    def _scrub(match: re.Match) -> str:
        text = match.group(1)
        text = re.sub(r"pinned [0-9a-f]{7,40}", " ", text)
        text = re.sub(r"holds at HEAD [0-9a-f]{7,40}", " ", text)
        text = re.sub(r"figures re-measured \d{4}-\d{2}-\d{2}", " ", text)
        # The hold clause is provenance too, and its shape and its words are owned by
        # build_proofs.py --check (CELL and the exact sentence rewrite() derives), so the number
        # scan is not the guard for it. Scrubbing only the date left the ceiling's "09:00" and
        # its date to be read as figures the page does not produce.
        text = re.sub(r"held since \d{4}-\d{2}-\d{2}: [^<]*", " ", text)
        return " " + text + " "

    page = re.sub(r'<span class="pin">(.*?)</span>', _scrub, page, flags=re.S)
    page = re.sub(r"<[^>]+>", " ", page)
    return re.sub(r"\s+", " ", html.unescape(page))



# --- every figure on the page must be one figures.json produces -----------------
# The window check above proves the figures it can pair with a label. This proves
# there is no other figure: any number a reader can see comes out of figures.json,
# or is named here with the reason it is not a measurement.

TOKEN = re.compile(r"(?<![\w.])[-+]?\d[\d,]*(?:\.\d+)?%?(?![\w])")

# A row says "pinned <sha>", which is a promise that a reader can fetch that commit and
# read the figure there. Nine rows on this page carried a sha that no clone of the tool
# had, while figures.json carried one that did, because nothing compared the two.
PIN = re.compile(r'<span class="pin">pinned\s+([0-9a-f]{7,40})')
ROW = re.compile(r'<td class="nm"><b>([^<]+)</b>')

ALLOWED = {
    "1": "the stage counter in the mechanism HUD (stage 1 of 5), not a measurement. It was "
         "passing before only because keyhawk's false-positive entry began with a 1",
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


PIN_DISTANCE_START = "<!-- pin-distance:start -->"
PIN_DISTANCE_END = "<!-- pin-distance:end -->"
# The block is excused from the number scan only while its own guard is in the tree. A hardcoded
# exemption would outlive the guard: delete check_pin_distance_page.py and the block would become
# exactly the place numbers live that nothing reads, which is the fault this scan exists to catch.
PIN_DISTANCE_OWNER = os.path.join(ROOT, "scripts", "check_pin_distance_page.py")


def pin_distance_is_owned() -> bool:
    return os.path.exists(PIN_DISTANCE_OWNER)


def unaccounted_figures(text: str) -> list:
    # The pin-distance block is provenance, not a measurement, and it has its own guard:
    # check_pin_distance_page.py compares every row of it with console/pin-distance.json, so a
    # distance on the page that the record does not carry is already a failure. Its numbers are a
    # commit count, a day count, a seven-character sha and the date it was measured - the same
    # provenance a pin cell carries, and scrubbed here for the same reason. Removing it from this
    # scan is only sound because that guard exists; a block with no owner would be a place numbers
    # could live that nothing reads.
    start, end = text.find(PIN_DISTANCE_START), text.find(PIN_DISTANCE_END)
    if pin_distance_is_owned() and start >= 0 and end > start:
        text = text[:start] + " " + text[end + len(PIN_DISTANCE_END):]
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


def rows_by_tool(raw: str) -> dict:
    """Each row's HTML, keyed by the tool name in its first cell, lowercased."""
    starts = [(m.group(1).lower(), m.start()) for m in ROW.finditer(raw)]
    out = {}
    for i, (name, start) in enumerate(starts):
        end = starts[i + 1][1] if i + 1 < len(starts) else len(raw)
        out[name] = raw[start:end]
    return out


def pin_problems(raw: str, figures: dict) -> list:
    """The pin a row shows must be the commit figures.json says the figure came from."""
    problems = []
    rows = rows_by_tool(raw)
    for tool, data in sorted(figures.get("tools", {}).items()):
        row = rows.get(tool.lower())
        if row is None:
            problems.append("%s: no row on the page, so its pin cannot be checked" % tool)
            continue
        found = PIN.search(row)
        if not found:
            problems.append("%s: the row shows no pin, so a reader cannot fetch the figure" % tool)
            continue
        if found.group(1) != data["source"]["commit"]:
            problems.append("%s: the row says pinned %s and figures.json records %s"
                            % (tool, found.group(1), data["source"]["commit"]))
    return problems


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    page_path = PAGE
    if argv[:1] == ["--page"] and len(argv) > 1:
        page_path = argv[1]
    page_html = open(page_path, encoding="utf-8").read()
    # Strip the pin-distance block before the visible-text pass: its markers are HTML comments and
    # visible() removes comments, so the block would otherwise reach the number scan with nothing
    # left to say which numbers are its own. It is scrubbed here, at the page, while the markers
    # still exist; unaccounted_figures keeps its own scrub for a caller that hands it raw text.
    start, end = page_html.find(PIN_DISTANCE_START), page_html.find(PIN_DISTANCE_END)
    if pin_distance_is_owned() and start >= 0 and end > start:
        page_html = (page_html[:start] + " "
                     + page_html[end + len(PIN_DISTANCE_END):])
    text = visible(page_html)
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
    failures.extend(pin_problems(page_html, figures))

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
