#!/usr/bin/env python3
"""Every condition the hub prints beside a figure is one the tool itself published.

The hub used to print a value and a label and nothing else. On 2026-12-30 that read as a
failure on shruti's row - "2,161 ms Median turn latency" beside "800 ms Latency budget" -
when the tool's record says the 800 is a constant in a formula rather than a measurement.
The fix is to copy the record's own `note` beside the figure, and this is the check that
makes the copy a copy: every note and qualifier in figures.json must appear, verbatim, in
the tool's record at the pinned commit. The hub cannot print a condition the tool never
published.

    python3 scripts/check_figure_notes.py

It also requires each note to be rendered in index.html beside its figure, so the reader
sees it rather than only the crawler.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIGURES = os.path.join(ROOT, "figures.json")
INDEX = os.path.join(ROOT, "index.html")
REPOS = os.environ.get("SOCSUITE_REPOS") or os.path.dirname(ROOT)

RECORD_PATHS = ("results/figures.json", "docs/figures.json", "figures.json",
                "docs/data/figures.json")


def git(repo: str, *args: str) -> str:
    out = subprocess.run(["git", "-C", repo] + list(args), capture_output=True, text=True)
    return out.stdout if out.returncode == 0 else ""


def repo_for(tool: str) -> str | None:
    """The clone for a tool, whatever case its directory happens to use.

    The tool keys are lowercase and the clones are not (PhishScope, not phishscope), so a
    lookup by exact name found nothing in CI and reported every note as unverifiable - the
    same case-sensitivity fault that made the README rows unreadable in the build (2026-12-30).
    """
    path = os.path.join(REPOS, tool)
    if os.path.isdir(path):
        return path
    try:
        names = sorted(os.listdir(REPOS))
    except OSError:
        return None
    for name in names:
        if name.lower() == tool.lower() and os.path.isdir(os.path.join(REPOS, name)):
            return os.path.join(REPOS, name)
    return None


def record_text(tool: str, commit: str) -> str | None:
    """The tool's whole record at the pin, as text, so a note can be found verbatim in it."""
    repo = repo_for(tool)
    if not repo:
        return None
    for path in RECORD_PATHS:
        raw = git(repo, "show", "%s:%s" % (commit, path))
        if raw:
            return raw
    return None


def problems() -> list:
    found = []
    doc = json.load(open(FIGURES, encoding="utf-8"))["tools"]
    html = open(INDEX, encoding="utf-8").read()
    noted = 0
    for tool, spec in doc.items():
        text = record_text(tool, spec["source"]["commit"])
        for figure in spec.get("jsonld") or []:
            note = figure.get("note")
            gap = figure.get("gap")
            qualifier = figure.get("qualifier")
            if not note:
                # No note and no stated gap is the silent case: a figure with nothing beside
                # it, which is what this check exists to end. A gap is a statement that the
                # conditions live in the tool's FACTS.md, so the reader knows what is missing.
                if not gap:
                    found.append("%s %r: no note and no stated gap, so the row says nothing "
                                 "about what the figure is out of" % (tool, figure["name"]))
                    continue
            span = '<span class="f"><b>%s</b> %s' % (figure["value"], figure["name"])
            start = html.find(span)
            if start < 0:
                found.append("%s %r: the hub row does not carry this figure" % (tool, figure["name"]))
                continue
            row_html = html[start:html.index("</span>", start)]
            for field, what in (("gap", "the stated gap"), ("divergence", "the divergence from the tool's HEAD")):
                value = figure.get(field)
                if value and value not in row_html:
                    found.append("%s %r: %s is not rendered beside the figure" % (tool, figure["name"], what))
            if not note:
                continue
            noted += 1
            if text is None:
                found.append("%s %r: there is no clone to verify its note against, so the "
                             "condition beside it is unproven" % (tool, figure["name"]))
                continue
            if note not in text:
                found.append("%s %r: the note %r is not in the tool's record at %s - the hub "
                             "would be printing a condition the tool never published"
                             % (tool, figure["name"], note[:80], spec["source"]["commit"][:7]))
            if qualifier and qualifier not in text:
                found.append("%s %r: the qualifier %r is not in the tool's record at %s"
                             % (tool, figure["name"], qualifier, spec["source"]["commit"][:7]))
            span = '<span class="f"><b>%s</b> %s' % (figure["value"], figure["name"])
            start = html.find(span)
            if start < 0:
                found.append("%s %r: the hub row does not carry this figure, so its note has "
                             "nowhere to be read" % (tool, figure["name"]))
                continue
            end = html.index("</span>", start)
            if note not in html[start:end]:
                found.append("%s %r: the note is in figures.json and not in the hub row"
                             % (tool, figure["name"]))
    gaps = sum(1 for spec in doc.values() for f in (spec.get("jsonld") or []) if f.get("gap"))
    print("ok   %d figure(s) carry the tool's own note, %d state where their conditions are"
          % (noted, gaps) if not found else "checked %d noted figure(s)" % noted)
    return found


def check_page_is_canonical() -> list:
    """The served page must carry each note exactly once, or the note pass appended twice.

    On 2026-12-30 the page carried a chain of five sentences in one row - the old gap wording,
    two dated gap sentences and the note - because the writer appended whenever the note was not
    already a substring, and every run's sentence was a character different. Asking the writer
    to render the committed page again and requiring that it changes nothing is the check that
    would have caught it: a writer that is not idempotent shows up as a diff here.
    """
    import collect_figure_notes as writer
    html = open(writer.INDEX, encoding="utf-8").read()
    doc = json.load(open(writer.FIGURES, encoding="utf-8"))
    _, changed = writer.render(doc, html)
    if changed:
        return ["%d hub row(s) do not carry their note exactly once; run "
                "scripts/collect_figure_notes.py" % changed]
    return []



def value_problems(doc: dict, html: str) -> list:
    """Each figure appears once in its own row, and the number there is figures.json's.

    The note check reads a span it found by value and name, so a value that moved left the old
    span in place: pramana's row carried both "11 of 11" and "13 of 13" for the same figure on
    2027-01-01, and the old one carried the note, so the stale number read as the annotated one.
    The writer now drops the stale span; this is the check that would have said so.
    """
    import re as _re
    import collect_figure_notes as writer

    found = []
    for tool, spec in doc["tools"].items():
        start, end = writer.row_bounds(html, spec)
        if start is None:
            found.append("%s: the hub table has no row linking to %s, so none of its figures could "
                         "be checked" % (tool, (spec.get("source") or {}).get("repo", "?")))
            continue
        row = html[start:end]
        for figure in spec.get("jsonld") or []:
            pattern = r'<span class="f"><b>([^<]*)</b> %s(?=[,<\s])' % _re.escape(figure["name"])
            stated = _re.findall(pattern, row)
            if not stated:
                found.append("%s %r: the hub row does not carry this figure" % (tool, figure["name"]))
                continue
            if len(set(stated)) > 1:
                # Two spans that state the same value are a rendering wart the note rule already
                # reports; two that state different values are the fault this rule exists for - a
                # stale number from an older run printed beside the current one, with the note on
                # whichever span the writer found first.
                found.append("%s %r: the hub row states this figure with %d different values (%s), "
                             "so a reader meets an older run's number beside the current one"
                             % (tool, figure["name"], len(set(stated)), ", ".join(sorted(set(stated)))))
            if figure["value"] not in stated:
                found.append("%s %r: the hub row states %s and figures.json records %r"
                             % (tool, figure["name"], ", ".join(stated), figure["value"]))
    return found


def main() -> int:
    html = open(INDEX, encoding="utf-8").read()
    doc = json.load(open(FIGURES, encoding="utf-8"))
    found = problems() + check_page_is_canonical() + value_problems(doc, html)
    if found:
        for line in found:
            print("FAIL %s" % line, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
