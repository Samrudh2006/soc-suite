"""Build the technical report PDFs from figures.json, and fail when one is stale.

The three reports on this site used to be hand-made snapshots: nine pages of prose
with numbers typed into them, dated 2026-12-23 and written from that week's run. By
2026-12-29 the loghawk report still said 0.2521 recall and 46 rules against a page
saying 0.9628 and 70. Nothing read the PDFs - a guard cannot grep a page image - so
they would have stayed wrong for as long as the site existed.

These are generated instead. Each report states, for its tool, every figure this hub
publishes, the value, and the file and commit that state it, so a reader can follow
any number to its source. `--check` rebuilds the same content from figures.json and
fails when the file on disk is not what the data says it should be.

What is not here: the old prose. It was written against a run that no longer exists
and could not be regenerated, so it is withdrawn rather than reprinted, and the
report says so on its first page.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import sys

try:                                     # run as a script, or imported as a module
    import atomic_io
except ImportError:                      # imported from the repository root
    import sys as _sys, os as _os
    _sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
    import atomic_io


HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
FIGURES = os.path.join(ROOT, "figures.json")
OUT = os.path.join(ROOT, "docs", "reports")
MANIFEST = os.path.join(OUT, "manifest.json")

NAMES = {"loghawk": "LogHawk", "beaconhunter": "BeaconHunter", "phishscope": "PhishScope"}
SUBTITLES = {
    "loghawk": "Offline log triage: what the rules catch, what the telemetry hides",
    "beaconhunter": "Packet captures into hypotheses an analyst can check",
    "phishscope": "Explainable phishing triage, with the false positives left in",
}
WITHDRAWN = (
    "The previous edition of this report was a hand-made snapshot written on "
    "2026-12-23 from that week's run. It stated figures that the tools no longer "
    "produce and that no check could read, so it has been withdrawn rather than "
    "reprinted. This edition is generated from the same figures the site publishes, "
    "and every number in it names the file and commit that states it."
)


def load():
    with open(FIGURES, encoding="utf-8") as handle:
        return json.load(handle)["tools"]


def rows(tool: str, spec: dict) -> list[list[str]]:
    """The table this report carries: every published figure and where it is stated."""
    out = []
    for prop in spec.get("jsonld") or []:
        sources = prop.get("sources") or []
        where = "; ".join("%s at %s" % (s["path"], s["commit"][:7]) for s in sources) or "no source"
        out.append([prop["name"], prop["value"], where])
    for figure in spec.get("withheld") or []:
        out.append([figure["name"], "withheld", figure["reason"]])
    return out


def digest(tool: str, spec: dict) -> str:
    """A hash of exactly what the report is built from, so a stale file is detectable.

    The recovered prose is part of what a report is built from - it is printed into the PDF
    after the table - so its bytes are in the hash. Without them a sentence in
    docs/reports/<tool>-prose.txt could say anything and `--check` would pass: the PDF on disk
    still matched the manifest, and the manifest still matched the figures. Found on 2026-12-30
    by planting exactly that fault and watching the guard accept it.
    """
    prose = os.path.join(OUT, "%s-prose.txt" % tool)
    prose_digest = ""
    if os.path.exists(prose):
        with open(prose, "rb") as handle:
            prose_digest = hashlib.sha256(handle.read()).hexdigest()
    payload = json.dumps({"tool": tool, "rows": rows(tool, spec),
                          "source": spec.get("source"), "prose": prose_digest}, sort_keys=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def build(tool: str, spec: dict) -> bytes:
    # Imported here, not at module level: --check compares digests and the file's
    # own sha256, so the gate must work on a runner where reportlab is not installed.
    # It failed exactly that way on 2026-12-29 and froze the hub for one run.
    from xml.sax.saxutils import escape
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import (PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table,
                                    TableStyle)
    buffer = io.BytesIO()
    styles = getSampleStyleSheet()
    title = ParagraphStyle("t", parent=styles["Title"], fontSize=22, leading=26)
    sub = ParagraphStyle("s", parent=styles["Normal"], fontSize=11, leading=15, spaceAfter=8)
    body = ParagraphStyle("b", parent=styles["Normal"], fontSize=9.5, leading=13)
    cell = ParagraphStyle("c", parent=styles["Normal"], fontSize=8, leading=10)
    # Uncompressed content streams on purpose: the report states its own content
    # digest, and --check reads that digest back out of the file's bytes to verify the
    # manifest against the PDF rather than the other way round. A file that vouches for
    # another has to be vouched for by something.
    doc = SimpleDocTemplate(buffer, pagesize=A4, pageCompression=0,
                            title="%s technical report" % NAMES[tool],
                            author="Venkata Satya Samrudh Dwivedula",
                            leftMargin=18 * mm, rightMargin=18 * mm,
                            topMargin=18 * mm, bottomMargin=18 * mm)
    story = [Paragraph(NAMES[tool].upper(), title),
             Paragraph("TECHNICAL REPORT / GENERATED", sub),
             Paragraph(SUBTITLES[tool], sub), Spacer(1, 6 * mm),
             Paragraph(WITHDRAWN, body), Spacer(1, 6 * mm),
             Paragraph("Built from <b>figures.json</b> of the SOC analyst suite. Every row "
                       "names the file and the commit that states it, so any number here can "
                       "be followed to its source. The report is generated by "
                       "<font face='Courier'>scripts/build_reports.py</font>; "
                       "<font face='Courier'>--check</font> fails when the file and the data "
                       "disagree, and the content digest below is what it compares - so a copy "
                       "found in a search result can be told from the current one.", body),
             Paragraph("content digest %s" % digest(tool, spec)[:32], body),
             Spacer(1, 5 * mm),
             Paragraph("Every figure this site publishes for %s, and the file that states it"
                       % NAMES[tool], sub)]
    table = [[Paragraph("figure", cell), Paragraph("value", cell),
              Paragraph("stated by", cell)]]
    table += [[Paragraph(escape(str(a)), cell), Paragraph(escape(str(b)), cell),
               Paragraph(escape(str(c)), cell)] for a, b, c in rows(tool, spec)]
    built = Table(table, colWidths=[52 * mm, 52 * mm, 66 * mm], repeatRows=1)
    built.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.4, (0.6, 0.6, 0.6)),
        ("BACKGROUND", (0, 0), (-1, 0), (0.92, 0.92, 0.92)),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(built)
    prose_path = os.path.join(OUT, "%s-prose.txt" % tool)
    if os.path.exists(prose_path):
        with open(prose_path, encoding="utf-8") as handle:
            prose = handle.read().strip()
        story.append(PageBreak())
        story.append(Paragraph("The written report, recovered", sub))
        story.append(Paragraph(
            "The narrative below is from the 2026-12-23 edition, recovered from the "
            "repository on 2026-12-29 by <font face='Courier'>"
            "scripts/recover_report_prose.py</font>. Every sentence that stated a number "
            "the tool's own record does not state at the commit this site pins has been "
            "removed; what is left is writing that is still true, and the table above "
            "carries the figures.", body))
        story.append(Spacer(1, 4 * mm))
        for paragraph in prose.split("\n\n"):
            if paragraph.strip():
                story.append(Paragraph(escape(paragraph.strip()), body))
                story.append(Spacer(1, 3 * mm))
    doc.build(story)
    # The page count goes in the manifest so the prose gate can check a page reference
    # ("Page 4 preserves ...") against the report it points at, rather than trusting it.
    return buffer.getvalue(), doc.page


def main() -> int:
    check = "--check" in sys.argv
    tools = load()
    manifest = {}
    problems = []
    if os.path.exists(MANIFEST) and check:
        with open(MANIFEST, encoding="utf-8") as handle:
            manifest = json.load(handle)
    for tool, spec in tools.items():
        if tool not in NAMES:
            continue
        name = "%s-technical-report.pdf" % tool
        path = os.path.join(OUT, name)
        want = digest(tool, spec)
        if check:
            # No build in the check path at all: the digest and the file's own bytes
            # are enough to tell a stale report from a current one, and building here
            # is what made the gate depend on reportlab and freeze the hub.
            data = b""
        else:
            data, pages = build(tool, spec)
        if check:
            recorded = manifest.get(name, {})
            if recorded.get("digest") != want:
                problems.append("%s is built from a different set of figures than figures.json "
                                "now states; re-run scripts/build_reports.py" % name)
                continue
            with open(path, "rb") as handle:
                data = handle.read()
            if hashlib.sha256(data).hexdigest() != recorded.get("sha256"):
                problems.append("%s does not match the file this data builds; re-run "
                                "scripts/build_reports.py" % name)
                continue
            # The manifest must agree with the file, not the other way round: the
            # report prints its own digest, and a manifest edited by hand cannot put
            # that string into a PDF.
            if want[:32].encode() not in data:
                problems.append("%s does not carry the digest of the figures it is built "
                                "from, so its manifest entry cannot be trusted; re-run "
                                "scripts/build_reports.py" % name)
            continue
        os.makedirs(OUT, exist_ok=True)
        with open(path, "wb") as handle:
            handle.write(data)
        manifest[name] = {"digest": want,
                          "sha256": hashlib.sha256(data).hexdigest(),
                          "figures": len(rows(tool, spec)),
                          "pages": pages}
        print("wrote %s (%d figures, %d pages)" % (name, len(rows(tool, spec)), pages))
    if not check:
        atomic_io.write_text(MANIFEST, json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    for problem in problems:
        print("STALE " + problem)
    if check and not problems:
        # A gate that says nothing on success cannot be told from one that crashed and exited 0.
        # The count is what makes the pass checkable: how many reports were compared, and how many
        # figures and pages are inside them.
        compared = sum(1 for tool in tools if tool in NAMES)
        figures = sum(len(rows(tool, spec)) for tool, spec in tools.items() if tool in NAMES)
        pages = sum(int(manifest.get("%s-technical-report.pdf" % tool, {}).get("pages") or 0)
                    for tool in tools if tool in NAMES)
        print("%d report(s) match their figures and their own recorded bytes (%d figures, %d pages)"
              % (compared, figures, pages))
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
