#!/usr/bin/env python3
"""Every number a report's prose states is one the report can back.

The reports are generated PDFs whose narrative is recovered text, and nothing read the
numbers in that narrative. On 2026-12-31 the phishscope report said "The current evaluator
uses 47 and its counts match every stored verdict" three lines above its own table row
"Deployed cutoff 51", while the pinned engine's weights carry `thresholds.malicious = 50.5`
and `flag_threshold` ceils - so 51 was right and 47 was a superseded refit. The filter that
was supposed to drop stale-number sentences kept it, because it tested whether each number
appeared *somewhere* in the tool's measurement file, and that file holds 192 distinct
numbers. A token that exists somewhere is not a claim that is backed.

So a number in the prose is backed when it is one of:

  figure    a published figure for that tool, in figures.json
  page      a page reference, verified against the page count of the built report
  year      a calendar year, or part of a date or a year range
  declared  listed in docs/reports/prose-allow.json with the source file, at the pin, that
            states it; the gate reads that file at that commit and requires the number

Anything else fails, and a sentence containing one is dropped when the prose is recovered
(scripts/recover_report_prose.py applies the same classification).

    python3 scripts/check_prose_numbers.py            # the gate
    python3 scripts/check_prose_numbers.py --reasons  # and what each declaration rests on

A declaration is a claim, so each one names something checkable and this gate checks it. An
allow-file that prints its reasons and verifies none is the false-exemption shape this whole
night was spent removing.
"""

from __future__ import annotations

import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
FIGURES = os.path.join(ROOT, "figures.json")
REPORTS = os.path.join(ROOT, "docs", "reports")
ALLOW = os.path.join(REPORTS, "prose-allow.json")
MANIFEST = os.path.join(REPORTS, "manifest.json")

sys.path.insert(0, HERE)
import check_figure_notes as notes          # repo_for() and git(), so a pin is read one way

# A probability written without its leading zero is still a number: the recovered prose says
# "F1 .9521 but flags .0122 of ham", and a pattern that needs a digit before the point cannot
# see either of them. Found by looking at the rendered page, not by the gate.
NUMBER = re.compile(r"(?<![\w.])(\d{1,3}(?:,\d{3})+|\d+(?:\.\d+)?|\.\d+)(?![\w])")
DATE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}\b"
    r"|\b\d{1,2} (?:January|February|March|April|May|June|July|August|September|October"
    r"|November|December) \d{4}\b"
    r"|\b(?:19|20)\d\d\s*[-–]\s*(?:19|20)\d\d\b")
PAGE = re.compile(r"\b[Pp]ages?\s+(\d+)(?:\s*[-–]\s*(\d+))?")
YEAR = re.compile(r"(?<![\d.])(?:19|20)\d\d(?![\d])")
# A section number from the old report's layout, not a claim: "From packets to candidates 2."
# The recovered prose is a flattened page, so headings arrive as "Title N." and the N is page
# furniture. Bounded to 1-12 and printed by the gate, so a claim hiding in this class is visible
# as a count rather than silently absorbed.
SECTION = re.compile(r"(?<![\d.])(\d{1,2})\.(?=\s|$)")


def digits(token: str) -> str:
    token = token.replace(",", "")
    return "0" + token if token.startswith(".") else token


def figure_values(spec: dict) -> set:
    """The numbers the hub publishes for a tool, with separators stripped.

    Values and probes only. A note is prose the tool wrote about a figure, and a number in
    a note is not a published figure - including them is how a filter ends up matching a
    number that appears anywhere on a page.
    """
    out = set()
    for entry in spec.get("jsonld") or []:
        for token in NUMBER.findall(str(entry.get("value", ""))):
            out.add(digits(token))
    for token in spec.get("probe") or []:
        out.add(digits(token))
    return out


def load_allow() -> dict:
    if not os.path.exists(ALLOW):
        return {}
    with open(ALLOW, encoding="utf-8") as handle:
        return (json.load(handle).get("tools") or {})


def declared(tool: str, allow: dict) -> dict:
    """value -> declaration, for one tool."""
    return {digits(str(entry["value"])): entry
            for entry in (allow.get(tool) or []) if "value" in entry}


def claims(text: str) -> list:
    """Every number the prose states that is a claim rather than a page, year or date.

    Returns (token, start) pairs with the non-claim spans removed, so a caller can report
    where a number sat rather than only that it was wrong.
    """
    masked = list(text)
    for pattern in (DATE, PAGE):
        for match in pattern.finditer(text):
            for index in range(match.start(), match.end()):
                masked[index] = " "
    for match in SECTION.finditer(text):
        if int(match.group(1)) <= 12:
            for index in range(match.start(), match.end()):
                masked[index] = " "
    flat = "".join(masked)
    out = []
    for match in NUMBER.finditer(flat):
        token = digits(match.group(1))
        # A bare year is a year, not a measurement, unless a figure carries the same number.
        if YEAR.fullmatch(token):
            continue
        out.append((token, match.start()))
    return out


def section_markers(text: str) -> list:
    """The layout numbers this prose carries, so the gate can say how many it let through."""
    return [m.group(0) for m in SECTION.finditer(text) if int(m.group(1)) <= 12]


def page_references(text: str) -> list:
    """Every page number the prose cites, so the report's own length can be checked."""
    out = []
    for match in PAGE.finditer(text):
        out.append(int(match.group(1)))
        if match.group(2):
            out.append(int(match.group(2)))
    return out


def normalise(text: str) -> str:
    """One line, single spaces: a quote is about the words, not where the file wraps."""
    return " ".join(text.split())


def source_text(tool: str, source: str) -> tuple:
    """The declared source file at the pin, or None when the clone is not here.

    `source` is "<repo>@<commit>:<path>", which names the clone, the commit and the file, so
    a declaration cannot drift to a commit the hub does not pin.
    """
    match = re.fullmatch(r"([\w.-]+)@([0-9a-f]{7,40}):(.+)", source.strip())
    if not match:
        return "unreadable", None
    repo_name, commit, path = match.groups()
    clone = notes.repo_for(repo_name.lower())
    if not clone:
        return "no-clone", None
    text = notes.git(clone, "show", "%s:%s" % (commit, path))
    # A clone that is here and cannot read the named commit is a broken declaration, not a
    # machine without the clone. Reporting both as "not checked" is how a wrong commit would
    # pass quietly - the same silent pass this gate exists to remove.
    return ("ok", text) if text else ("unreadable", None)


def check_reason(tool: str, value: str, entry: dict) -> str:
    """'ok', 'missing-source', 'no-quote' or 'not-in-source' for one declaration.

    The quote is the verifier. A value alone is a token that can appear anywhere in a large
    page - on 2026-12-31 the first version of this file declared "14" against a facts page
    where the only 14 was `margin: 14px` - so a declaration has to carry the words around
    the number, and the gate requires those words at the pin, verbatim.
    """
    quote = entry.get("quote")
    if not quote:
        return "no-quote"
    status, text = source_text(tool, str(entry.get("source", "")))
    if status == "no-clone":
        return "missing-source"
    if status != "ok":
        return "not-in-source"
    if normalise(quote) not in normalise(text):
        return "not-in-source"
    return "ok" if value in {digits(m.group(1)) for m in NUMBER.finditer(quote)} else "no-quote"


def main() -> int:
    show_reasons = "--reasons" in sys.argv
    with open(FIGURES, encoding="utf-8") as handle:
        figures = json.load(handle)["tools"]
    allow = load_allow()
    pages = {}
    if os.path.exists(MANIFEST):
        with open(MANIFEST, encoding="utf-8") as handle:
            pages = {name.split("-technical-report")[0]: spec.get("pages")
                     for name, spec in json.load(handle).items()}
    failures = []
    declared_total = declared_ok = 0
    for tool in sorted(figures):
        path = os.path.join(REPORTS, "%s-prose.txt" % tool)
        if not os.path.exists(path):
            continue
        text = open(path, encoding="utf-8").read()
        published = figure_values(figures[tool])
        declared_here = declared(tool, allow)
        for token, start in claims(text):
            if token in published or token in declared_here:
                continue
            where = text[max(0, start - 45):start + 25].replace("\n", " ")
            failures.append((tool, token, where))
        for page in page_references(text):
            limit = pages.get(tool)
            if limit and page > limit:
                failures.append((tool, "page %d" % page,
                                 "the report is %d page(s) long" % limit))
        for value, entry in declared_here.items():
            if value not in {token for token, _ in claims(text)}:
                failures.append((tool, value,
                                 "declared in prose-allow.json but no longer stated"))
                continue
            declared_total += 1
            status = check_reason(tool, value, entry)
            if status == "ok":
                declared_ok += 1
            elif status in ("not-in-source", "no-quote"):
                failures.append((tool, value,
                                 "declared against %s, which does not state it as quoted"
                                 % entry.get("source")))
            else:
                print("note: %s %s declared against %s, not checked here (no clone)"
                      % (tool, value, entry.get("source")))
            if show_reasons:
                print("  %-13s %-8s %-22s %s" % (tool, value, status,
                                                 entry.get("note", "")))
    if failures:
        for tool, token, where in failures:
            print("FAIL %s: the prose states %s with nothing backing it: ...%s..."
                  % (tool, token, where))
        print("%d number(s) in the reports' prose have no figure, page, year or declaration"
              % len(failures))
        return 1
    markers = sum(len(section_markers(open(os.path.join(REPORTS, "%s-prose.txt" % tool),
                                           encoding="utf-8").read()))
                  for tool in sorted(figures)
                  if os.path.exists(os.path.join(REPORTS, "%s-prose.txt" % tool)))
    print("prose numbers: %d declaration(s), %d verified against their named source, "
          "%d layout number(s) treated as section headings" % (declared_total, declared_ok, markers))
    return 0


if __name__ == "__main__":
    sys.exit(main())
