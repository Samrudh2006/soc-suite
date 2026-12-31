#!/usr/bin/env python3
"""Copy each figure's own note out of the tool's record and put it beside the figure.

The hub used to print a value and a label and nothing else, and the record it came from
carried a `note` explaining what the number is out of and under what conditions it was
measured. On 2026-12-30 that read as a failure on shruti's row - "2,161 ms Median turn
latency" beside "800 ms Latency budget" - when the record says the 800 is a constant in
VTS = 100 x quality x 800/(800 + turn_ms), a weight in a formula and not a measurement.

So: for every figure, read the tool's own record at the pin, take the `note` verbatim, and
write it into figures.json beside the value. Then render it into the hub row, after the
label, so a reader sees the condition without going to the tool.

    python3 scripts/collect_figure_notes.py --dry-run   # say what it would change
    python3 scripts/collect_figure_notes.py             # write figures.json and index.html

Two rules this keeps:
  - the note is copied, never paraphrased, so `check_figure_notes.py` can prove it is a
    substring of the tool's record at the pin;
  - a figure whose record carries no note is left alone and printed as un-noted, rather
    than given a sentence nobody measured.
"""

from __future__ import annotations

import argparse
import json
import os
import re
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


_added_cache: dict = {}


def record_added(tool: str) -> str | None:
    """The date the tool's record first appeared, or None if it never did.

    A row that says "the tool publishes no figure record" describes the tool; the true
    statement describes the pin - the record exists now, it did not at the commit the hub
    pins. Saying when it appeared and what the pin is turns a vague gap into a dated one.
    """
    if tool in _added_cache:
        return _added_cache[tool]
    repo = repo_for(tool)
    added = None
    if repo:
        out = git(repo, "log", "--all", "--diff-filter=A", "--format=%cs", "--", *RECORD_PATHS)
        dates = [line.strip() for line in out.splitlines() if line.strip()]
        added = dates[-1] if dates else None
    _added_cache[tool] = added
    return added


def pin_date(tool: str, spec: dict) -> str | None:
    repo = repo_for(tool)
    if not repo:
        return None
    out = git(repo, "show", "-s", "--format=%cs", spec["source"]["commit"]).strip()
    return out or None


def gap_sentence(tool: str, spec: dict, has_record: bool) -> str:
    if has_record:
        return ("the tool's record carries no note for this figure; its conditions are in "
                "FACTS.md")
    added, pinned = record_added(tool), pin_date(tool, spec)
    if added and pinned and added == pinned:
        return ("conditions are in this tool's FACTS.md; the tool's record was added on %s, "
                "the same day as the commit this hub pins, and is not in that commit" % added)
    if added and pinned and added > pinned:
        return ("conditions are in this tool's FACTS.md; the tool's record first appears %s "
                "and this hub pins %s, before the record existed" % (added, pinned))
    return ("conditions are in this tool's FACTS.md; the tool publishes no figure record "
            "at the commit this hub pins")


def record(tool: str, spec: dict) -> dict | None:
    repo = repo_for(tool)
    if not repo:
        return None
    for path in RECORD_PATHS:
        raw = git(repo, "show", "%s:%s" % (spec["source"]["commit"], path))
        if raw:
            try:
                return json.loads(raw)
            except ValueError:
                continue
    return None


def norm(value: str) -> str:
    return re.sub(r"[^0-9a-z%.]", "", str(value).lower())


def note_for(figure: dict, doc: dict) -> str | None:
    """The record's note for a figure: by hub_name first, then by value, then by name."""
    entries = doc.get("figures") or []
    wanted = norm(figure["value"])
    for entry in entries:
        if entry.get("hub_name") and entry["hub_name"] == figure["name"] and entry.get("note"):
            return entry["note"]
    matches = [e for e in entries if norm(e.get("value", "")) == wanted and e.get("note")]
    if len(matches) == 1:
        return matches[0]["note"]
    for entry in matches:
        if norm(entry.get("name", "")) and norm(entry.get("name", "")) in norm(figure["name"]):
            return entry["note"]
    return None



def row_bounds(html: str, spec: dict) -> tuple:
    """The tool's own row in the hub table, so a figure is looked for in the right row.

    A figure's name is not unique across the table - two tools can both publish a
    "Precision" - so a search from the top of the page can find another tool's span and
    rebuild that one. The row is identified by the repository link every row carries.
    """
    repo = ((spec.get("source") or {}).get("repo") or "").split("/")[-1]
    if repo:
        # The links are mixed case in the page (LogHawk, BeaconHunter) while figures.json keys
        # tools in lower case, so the match is on the name, not on a spelling of it.
        for match in re.finditer(r"github\.com/Samrudh2006/([A-Za-z0-9_.-]+)", html):
            if match.group(1).lower() == repo.lower():
                return html.rfind("<tr", 0, match.start()), html.find("</tr>", match.start()) + len("</tr>")
    # No row is not "the whole page": a fallback to the whole document let a figure called
    # "Precision" match another tool's row and reported a duplicate that was not there.
    return None, None


def drop_stale(html: str, spec: dict, figure: dict) -> tuple:
    """Remove a span for this figure's name that states a value figures.json no longer does.

    The span is keyed by value and name, so the moment a figure's value moves - pramana's
    corpus grew from 11 to 13 scenarios on 2027-01-01 - the writer stops finding the old span
    and annotates the new one, leaving the old span in place. A reader then met both numbers
    on one row, and the old one carried the note, so it read as the annotated value. The
    name is the stable key; the value is what has to be checked against the record.
    """
    pattern = re.compile(r'<span class="f"><b>([^<]*)</b> %s(?=[,<\s])' % re.escape(figure["name"]))
    removed = 0
    start, end = row_bounds(html, spec)
    if start is None:
        return html, removed
    pos = start
    while True:
        match = pattern.search(html, pos, end)
        if not match:
            return html, removed
        stop = html.index("</span>", match.end()) + len("</span>")
        if match.group(1) != figure["value"]:
            html = html[:match.start()] + html[stop:]
            end -= stop - match.start()
            pos = match.start()
            removed += 1
            continue
        pos = stop


def render(doc: dict, html: str) -> tuple:
    """Put each note in the hub row beside its figure, once, and count what changed.

    The injected text is wrapped in `<i class="nt">` so a rerun replaces it instead of adding
    another copy. The first version appended whenever the note was not already there, which is
    true after the note changes by one character - and on 2026-12-30 the served page ended up
    carrying a chain of five: the old gap wording, two dated gap sentences, and the note, each
    appended by a different run. Nothing failed, because the check asked whether the note was
    present and never whether it was present once.
    """
    changed = 0
    for tool, spec in doc["tools"].items():
        for figure in spec.get("jsonld") or []:
            pieces = [figure.get("note") or figure.get("gap"), figure.get("divergence")]
            note = " - ".join(piece for piece in pieces if piece)
            html, dropped = drop_stale(html, spec, figure)
            changed += dropped
            key = '<b>%s</b> %s' % (figure["value"], figure["name"])
            needle = '<span class="f">' + key
            # Canonical means one span per figure per row. The row had been growing a second,
            # noteless span beside the noted one - the renderer rebuilt the first and never
            # looked for another - so a reader met every number twice and a later edit could
            # change one of them. Drop the repeats first, then rebuild the one that stays.
            start = html.find(needle)
            if start < 0:
                continue
            while True:
                later = html.find(needle, start + 1)
                if later < 0:
                    break
                stop = html.index("</span>", later) + len("</span>")
                html = html[:later] + html[stop:]
                changed += 1
            end = html.index("</span>", start)
            span = html[start:end]
            want = ' <i class="nt">- %s</i>' % note if note else ""
            marker = re.search(r'\s*<i class="nt">.*?</i>\s*$', span, re.S)
            rebuilt = (span[:marker.start()] if marker else span) + want
            if rebuilt != span:
                html = html[:start] + rebuilt + html[end:]
                changed += 1
    return html, changed


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)
    doc = json.load(open(FIGURES, encoding="utf-8"))
    added = unchanged = 0
    missing = []
    for tool, spec in doc["tools"].items():
        record_doc = record(tool, spec)
        for figure in spec.get("jsonld") or []:
            note = note_for(figure, record_doc) if record_doc else None
            if not note:
                missing.append("%s: %s" % (tool, figure["name"]))
                continue
            if figure.get("note") == note:
                unchanged += 1
                continue
            figure["note"] = note
            added += 1
    print("notes: %d added or updated, %d already there, %d figure(s) with no note in the record"
          % (added, unchanged, len(missing)))
    for line in missing:
        print("  no note: " + line)
    # A figure whose tool publishes no note cannot be given one - authoring it here is the
    # fault this work exists to remove. It is not left bare either: the row says where the
    # conditions are, so the gap is stated rather than silent.
    gaps = 0
    for tool, spec in doc["tools"].items():
        has_record = record(tool, spec) is not None
        for figure in spec.get("jsonld") or []:
            if figure.get("note"):
                figure.pop("gap", None)
                continue
            gap = gap_sentence(tool, spec, has_record)
            if figure.get("gap") != gap:
                figure["gap"] = gap
                gaps += 1
    print("stated a gap for %d figure(s) whose tool publishes no note" % gaps)

    if args.dry_run:
        print("dry run: nothing written")
        return 0
    atomic_io.write_text(FIGURES, json.dumps(doc, indent=1, ensure_ascii=False) + "\n")
    print("wrote figures.json")
    html, rendered = render(doc, open(INDEX, encoding="utf-8").read())
    if rendered:
        atomic_io.write_text(INDEX, html)
    print("rendered %d note(s) beside their figure in index.html" % rendered)
    return 0


if __name__ == "__main__":
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import atomic_io
    sys.exit(main())
