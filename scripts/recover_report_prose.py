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


def current_numbers(tool: str) -> set[str]:
    repo = os.path.join(os.path.dirname(ROOT), REPOS[tool])
    out = subprocess.run(["git", "-C", repo, "show", "origin/main:%s" % SOURCES[tool]],
                         capture_output=True, text=True)
    if out.returncode != 0:
        raise SystemExit("cannot read %s's measurement file" % tool)
    flat = lambda s: re.sub(r"[,\s]", "", s)
    return {flat(m) for m in NUM.findall(out.stdout)}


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


def main() -> int:
    write = "--write" in sys.argv
    for tool in SOURCES:
        have = current_numbers(tool)
        kept, dropped = [], 0
        for sentence in sentences(old_text(tool)):
            numbers = [re.sub(r"[,\s]", "", n) for n in NUM.findall(sentence)]
            if all(n in have for n in numbers):
                kept.append(sentence)
            else:
                dropped += 1
        text = " ".join(kept)
        print("%-13s kept %d sentences, dropped %d whose numbers the run no longer states"
              % (tool, len(kept), dropped))
        if write:
            path = os.path.join(OUT, "%s-prose.txt" % tool)
            atomic_io.write_text(path, text + "\n")
            print("  wrote", os.path.relpath(path, ROOT))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
