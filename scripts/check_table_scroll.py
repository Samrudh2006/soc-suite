#!/usr/bin/env python3
"""A table's scroll box is only a scroll box when its rule survived the build.

The bug this exists for, found on the served page on 2026-12-29: coverage.html
wrapped both tables in <div class="tscroll"> and still scrolled 485px wide at a
390 viewport. build_coverage.py inserted the rule with page.replace("table{", ...)
while that stylesheet writes "table {", so the replace matched nothing, overflow-x
computed to visible, and the 465px table spilled out of its box. build_coverage.py
--check passed throughout: it compares the page against the same render that
omitted the rule, which is a consistency check, not a correctness one.

So this reads the built HTML, not the builder. Three things, each decided from the
file a reader gets:

* every table with five or more columns is immediately inside a .tscroll div. Four
  columns or fewer fit a 390 viewport (facts.html measures 346px there), so a
  narrow table is left alone rather than forced into a 520px box it does not need;
* a page that contains .tscroll defines a .tscroll rule with overflow-x auto or
  scroll - the wrapper without the rule is exactly the failure above;
* a page that wraps tables keeps a min-width on .tscroll table, so the box scrolls
  instead of squeezing six columns to nothing.

Pages examined is printed. Zero pages, or zero tables, is a failure: a guard that
looked at nothing is not a pass.

    python3 scripts/check_table_scroll.py
    python3 scripts/check_table_scroll.py --json
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WRAP_COLUMNS = 5  # a table with this many columns cannot fit 390px; below it, it can
TABLE = re.compile(r"<table\b[^>]*>(.*?)</table>", re.S | re.I)
CELL = re.compile(r"<t[hd]\b", re.I)
WRAPPED = re.compile(r'<div class="tscroll">\s*<table\b', re.I)
RULE = re.compile(r"\.tscroll\s*\{([^}]*)\}", re.I)
MINWIDTH = re.compile(r"\.tscroll\s+table\s*\{([^}]*)\}", re.I)


def columns(row_html: str) -> int:
    """Columns of a table, from its widest row: a thead cell and a tbody cell are one column."""
    widest = 0
    for row in re.findall(r"<tr\b[^>]*>(.*?)</tr>", row_html, re.S | re.I):
        widest = max(widest, len(CELL.findall(row)))
    return widest


def scrolls(rule_body: str) -> bool:
    for decl in rule_body.split(";"):
        if ":" not in decl:
            continue
        prop, value = decl.split(":", 1)
        if prop.strip().lower() in ("overflow-x", "overflow"):
            value = value.strip().lower()
            if value.startswith(("auto", "scroll")):
                return True
            if value.startswith("overlay"):
                return True
    return False


def check_page(path: str) -> dict:
    with open(path, encoding="utf-8") as handle:
        page = handle.read()
    tables = TABLE.findall(page)
    wrapped = len(WRAPPED.findall(page))
    widths = [columns(body) for body in tables]
    wide = [n for n in widths if n >= WRAP_COLUMNS]
    problems = []
    rule = RULE.search(page)
    if wrapped and not rule:
        problems.append("%d table(s) wrapped in .tscroll but no .tscroll rule in the page"
                        % wrapped)
    elif wrapped and not scrolls(rule.group(1)):
        problems.append(".tscroll rule does not set overflow-x to auto or scroll: %r"
                        % rule.group(1).strip())
    if wrapped:
        minw = MINWIDTH.search(page)
        if not minw or "min-width" not in minw.group(1):
            problems.append(".tscroll table has no min-width, so the box squeezes instead of scrolling")
    if wide and wrapped < len(wide):
        problems.append("%d table(s) with %d+ columns and only %d wrapped"
                        % (len(wide), WRAP_COLUMNS, wrapped))
    return {"page": os.path.relpath(path, ROOT), "tables": len(tables),
            "wrapped": wrapped, "columns": widths, "wide": len(wide),
            "problems": problems}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    pages = sorted(p for p in glob.glob(os.path.join(ROOT, "*.html")))
    if not pages:
        print("no pages to examine", file=sys.stderr)
        return 1
    reports = [check_page(p) for p in pages]
    examined = sum(r["tables"] for r in reports)
    problems = [(r["page"], text) for r in reports for text in r["problems"]]
    if args.json:
        print(json.dumps({"pages": reports, "tables": examined,
                          "problems": [{"page": p, "problem": t} for p, t in problems]},
                         indent=1))
    else:
        for report in reports:
            note = ("wrapped %d/%d, widest %d column(s)"
                    % (report["wrapped"], report["tables"],
                       max(report["columns"]) if report["columns"] else 0))
            print("%-14s %s%s" % (report["page"], note,
                                  "" if not report["problems"] else "  <- " + report["problems"][0]))
        print("soc-suite      %d page(s), %d table(s), %d problem(s)"
              % (len(reports), examined, len(problems)))
    if not examined:
        print("no table on any page: nothing was checked", file=sys.stderr)
        return 1
    if problems:
        for page, text in problems:
            print("%s: %s" % (page, text), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
