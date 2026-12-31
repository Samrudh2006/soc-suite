"""Recover the prose from the withdrawn technical reports, minus the stale numbers.

The reports were nine pages of writing about these tools, and the fact that their
numbers had gone stale was a reason to fix the numbers, not to lose the writing. The
old PDFs are in git history; this pulls their text back, keeps every sentence whose
numbers the tool's own measurement file still states, and drops the ones that only made
sense with a figure nothing produces any more.

    python3 scripts/recover_report_prose.py --write

It writes docs/reports/<tool>-prose.txt, which the report builder includes. The output
is committed rather than recovered at build time, because CI checks out one commit and
cannot see the history this reads.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys

try:                                     # run as a script, or imported as a module
    import atomic_io
except ImportError:                      # imported from the repository root
    import sys as _sys, os as _os
    _sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
    import atomic_io

import check_prose_numbers as prose

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "docs", "reports")
OLD = "02141d6^"          # the commit before the hand-made reports were replaced
SOURCES = {               # the file each tool names as its measurement source
    "loghawk": "MEASUREMENTS.md",
    "beaconhunter": "docs/facts.html",
    "phishscope": "docs/facts.html",
}
REPOS = {"loghawk": "loghawk", "beaconhunter": "beaconhunter", "phishscope": "PhishScope"}
NUM = re.compile(r"\d[\d,.]*")


def old_text(tool: str) -> str:
    data = subprocess.run(["git", "-C", ROOT, "show", "%s:docs/reports/%s-technical-report.pdf"
                           % (OLD, tool)], capture_output=True)
    if data.returncode != 0:
        raise SystemExit("cannot read the old %s report out of git history" % tool)
    path = "/tmp/%s-old-report.pdf" % tool
    with open(path, "wb") as handle:
        handle.write(data.stdout)
    text = subprocess.run(["pdftotext", path, "-"], capture_output=True, text=True)
    if text.returncode != 0:
        raise SystemExit("pdftotext failed on the old %s report" % tool)
    return text.stdout


def backing(tool: str, figures: dict, allow: dict) -> tuple:
    """What a sentence's numbers have to be: a published figure, or a verified declaration.

    Two things changed here on 2026-12-31, and both were the same fault. The old rule asked
    whether each number appeared *somewhere* in the tool's measurement file at origin/main,
    which kept "the current evaluator uses 47" because 47 sits somewhere in a page of 192
    numbers - and it read the tool's main while the report's table is built at the pin, so a
    sentence could be kept by a commit the hub does not publish. A number is backed when the
    hub publishes it or when docs/reports/prose-allow.json declares it with a quote the gate
    checks at the pin. Everything else is a stale number and the sentence goes.
    """
    return prose.figure_values(figures[tool]), set(prose.declared(tool, allow))


def sentences(text: str) -> list[str]:
    """Paragraphs, then sentences, with the page furniture removed."""
    body = []
    for block in re.split(r"\n\s*\n", text):
        block = " ".join(block.split())
        if len(block.split()) < 8:
            continue                      # headings, page numbers, labels
        if re.match(r"^[A-Z0-9 /&-]{4,}$", block):
            continue                      # all-caps running heads
        body.append(block)
    out = []
    for block in body:
        out.extend(s.strip() for s in re.split(r"(?<=[.!?])\s+", block) if s.strip())
    return out


# A sentence that opens by pointing at the sentence before it cannot stand alone. Dropping a
# stale-number sentence leaves its neighbours joined, and on 2026-12-31 that produced "That
# reduces trivial overlap but is not a true campaign or time split" with no "that" on the page,
# and "The three controls include ..." with no corpus sentence listing them. The number filter
# cannot see either, because neither sentence carries a stale number.
ANAPHOR = re.compile(r"^(?:It|Its|It's|This|That|These|Those|They|Them|Their|Such|Both|"
                     r"The (?:two|three|four|five|six|seven|eight|nine|ten|latter|former|"
                     r"first|second))\b")


def main() -> int:
    write = "--write" in sys.argv
    with open(os.path.join(ROOT, "figures.json"), encoding="utf-8") as handle:
        figures = json.load(handle)["tools"]
    allow = prose.load_allow()
    for tool in SOURCES:
        published, declared_here = backing(tool, figures, allow)
        all_sentences = sentences(old_text(tool))
        keep = []
        for sentence in all_sentences:
            numbers = [token for token, _ in prose.claims(sentence)]
            # A page cross-reference is furniture of the 2026-12-23 nine-page edition. The
            # rebuilt report is shorter, so "Page 6 is the held-out check" points past the end
            # of the file it is printed in - a dangling reference the number filter cannot see,
            # because the page number is not a claim about a measurement.
            if prose.page_references(sentence):
                keep.append(False)
                continue
            keep.append(all(n in published or n in declared_here for n in numbers))
        # Then the sentences that only made sense because of one that just went.
        changed = True
        while changed:
            changed = False
            for index, sentence in enumerate(all_sentences):
                if not keep[index] or not ANAPHOR.match(sentence):
                    continue
                if index and not keep[index - 1]:
                    keep[index] = False
                    changed = True
        kept = [s for s, k in zip(all_sentences, keep) if k]
        dropped = [s for s, k in zip(all_sentences, keep) if not k]
        text = " ".join(kept)
        print("%-13s kept %d sentences, dropped %d whose numbers the pin no longer states "
              "or that pointed at one of them" % (tool, len(kept), len(dropped)))
        if "--show-dropped" in sys.argv:
            for sentence in dropped:
                print("   dropped:", sentence[:160])
        if write:
            path = os.path.join(OUT, "%s-prose.txt" % tool)
            atomic_io.write_text(path, text + "\n")
            print("  wrote", os.path.relpath(path, ROOT))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
