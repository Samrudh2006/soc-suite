"""Build coverage.html: what each of the three tools covers, and what it does not.

Each repository publishes its own ATT&CK matrix, generated from its own mapping and its
own measurements. This page does not restate those numbers from memory - it reads the
three committed pages out of the sibling clones and draws one table across them, so a
technique one tool covers and another does not is visible in one place.

    python scripts/build_coverage.py            # write coverage.html
    python scripts/build_coverage.py --check     # fail if the page is stale

The counts and the technique rows come from the matrices themselves. A tool whose
matrix is missing is named on the page as missing rather than quietly left out: an
empty column would read as "covers nothing".
"""
from __future__ import annotations

import argparse
import html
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

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SIBLING = os.environ.get("SOCSUITE_REPOS") or os.path.dirname(ROOT)


def _pins() -> dict:
    path = os.path.join(ROOT, "figures.json")
    try:
        doc = json.load(open(path, encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return {name.lower(): (spec.get("source") or {}).get("commit", "")
            for name, spec in (doc.get("tools") or {}).items()}


PINS = _pins()
OUT = os.path.join(ROOT, "coverage.html")

TOOLS = [
    ("loghawk", "LogHawk", "logs", "https://samrudh2006.github.io/loghawk/",
     "https://github.com/Samrudh2006/loghawk/blob/main/docs/ATTACK-MATRIX.md"),
    ("beaconhunter", "BeaconHunter", "packets", "https://samrudh2006.github.io/beaconhunter/",
     "https://github.com/Samrudh2006/beaconhunter/blob/main/docs/ATTACK-MATRIX.md"),
    ("PhishScope", "PhishScope", "reported mail", "https://samrudh2006.github.io/PhishScope/",
     "https://github.com/Samrudh2006/PhishScope/blob/main/docs/ATTACK-MATRIX.md"),
]

# The three repositories word their headings differently, and one of them links each
# technique id to attack.mitre.org. The parser reads all three shapes rather than
# asking three repositories to converge on a house style for a page this script reads.
HEADINGS = (
    ("## covered", "covered"),
    ("## partial", "partial"),
    ("## deliberately not covered", "not covered"),
    ("## not covered", "not covered"),
    # A technique a rule targets but the tuned suite never replays is covered by a rule,
    # so it counts as covered here; whether it fired is that repository's own column.
    ("## techniques a rule targets", "covered"),
)
# Only the technique id is read from a row. The second column is a tactic in one
# repository, a name in another and a rule list in a third, so reading it as a name
# printed "Credential Access" and "3" as technique names on the first build of this page.
ROW = re.compile(r"^\|\s*(?:\[)?(T\d{4}(?:\.\d{3})?)(?:\])?[^|]*\|")


def pinned_text(directory: str, relpath: str) -> str | None:
    """The file at the commit this repository pins, not at whatever the clone happens to be on.

    The matrix used to be read from the sibling clone's working tree. In CI the clone is fresh at
    the pin; on a box where the clone has moved on it is not, so the page built locally and the
    page built in CI disagreed and the check said "coverage.html is stale" with nothing wrong
    with the commit. Reading at the pin makes the build reproducible and the check meaningful.
    """
    pin = PINS.get(directory.lower(), "")
    repo = os.path.join(SIBLING, directory)
    if not pin or not os.path.isdir(os.path.join(repo, ".git")):
        path = os.path.join(repo, relpath)
        return open(path, encoding="utf-8").read() if os.path.exists(path) else None
    result = subprocess.run(["git", "-C", repo, "show", "%s:%s" % (pin, relpath)],
                            capture_output=True, text=True)
    return result.stdout if result.returncode == 0 else None


def read_matrix(directory: str) -> dict:
    """Techniques per claim, read off a repository's generated matrix page."""
    text = pinned_text(directory, "docs/ATTACK-MATRIX.md")
    path = os.path.join(SIBLING, directory, "docs", "ATTACK-MATRIX.md")
    if text is None:
        return {"missing": True, "path": path}
    claim = None
    found = {"covered": {}, "partial": {}, "not covered": {}, "missing": False}
    if True:
        for line in text.splitlines():
            if line.startswith("## "):
                lowered = line.strip().lower()
                claim = None
                for prefix, name in HEADINGS:
                    if lowered.startswith(prefix):
                        claim = name
                        break
                # "## Out of scope" is a boundary, not a coverage claim, so it is
                # skipped rather than counted as a gap.
                continue
            row = ROW.match(line)
            if row and claim:
                found[claim].setdefault(row.group(1), True)
    return found


def render(tools: list) -> str:
    techniques = set()
    for _, _, _, _, _, data in tools:
        if data.get("missing"):
            continue
        for claim in ("covered", "partial", "not covered"):
            techniques.update(data[claim])
    ordered = sorted(techniques)

    rows = []
    for technique in ordered:
        cells = []
        for _, _, _, _, _, data in tools:
            if data.get("missing"):
                cells.append('<td class="na">?</td>')
                continue
            if technique in data["covered"]:
                cells.append('<td class="yes">covered</td>')
            elif technique in data["partial"]:
                cells.append('<td class="part">partial</td>')
            else:
                cells.append('<td class="no">not covered</td>')
        rows.append("<tr><td class=\"mono\">%s</td>%s</tr>" % (technique, "".join(cells)))

    summary = []
    for directory, label, artefact, site, matrix, data in tools:
        if data.get("missing"):
            summary.append("<tr><td><a href=\"%s\">%s</a></td><td>%s</td>"
                           "<td colspan=\"3\" class=\"no\">matrix missing in this build</td>"
                           "<td><a href=\"%s\">matrix</a></td></tr>"
                           % (site, label, artefact, matrix))
            continue
        summary.append(
            "<tr><td><a href=\"%s\">%s</a></td><td>%s</td><td class=\"yes\">%d</td>"
            "<td class=\"part\">%d</td><td class=\"no\">%d</td>"
            "<td><a href=\"%s\">matrix</a></td></tr>"
            % (site, label, artefact, len(data["covered"]), len(data["partial"]),
               len(data["not covered"]), matrix))

    total_covered = len({t for _, _, _, _, _, d in tools if not d.get("missing")
                         for t in d["covered"]})
    page = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ATT&CK coverage across the three tools</title>
<style>
  :root {{ --ink:#14181d; --muted:#5a6672; --line:#d6dbe1; --bg:#fbfcfd; --accent:#1f4d7a;
          --ok:#155724; --part:#7a5b00; --bad:#8c1d18; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; background:var(--bg); color:var(--ink);
         font:15px/1.6 -apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif; }}
  header, main, footer {{ max-width:1000px; margin:0 auto; padding:0 20px; }}
  header {{ padding-top:34px; }}
  h1 {{ font-size:26px; margin:0 0 8px; letter-spacing:-.01em; }}
  .lede {{ color:var(--muted); margin:0 0 6px; max-width:78ch; }}
  h2 {{ font-size:17px; margin:30px 0 10px; }}
  table {{ width:100%; border-collapse:collapse; font-size:14px; margin-bottom:8px; }}
  th,td {{ text-align:left; padding:7px 9px; border-bottom:1px solid var(--line); vertical-align:top; }}
  th {{ font-size:12px; text-transform:uppercase; letter-spacing:.05em; color:var(--muted); }}
  .mono {{ font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:13px; }}
  .yes {{ color:var(--ok); }} .part {{ color:var(--part); }} .no {{ color:var(--bad); }}
  .na {{ color:var(--muted); }}
  footer {{ padding:24px 20px 50px; color:var(--muted); font-size:13px; }}
  a {{ color:var(--accent); }}
</style>
</head>
<body>
<header>
  <h1>ATT&amp;CK coverage across the three tools</h1>
  <p class="lede">Each tool publishes its own matrix, generated from its own mapping and
  its own measurements. This page is those three pages read together: a technique one
  tool covers and another does not is visible in one row, and every "not covered" cell
  is a technique that tool says it does not handle.</p>
  <p class="lede">{total_covered} technique(s) are covered by at least one tool.
  The tools read different artefacts - a log file, a packet capture, a message - so the
  gaps are mostly boundaries rather than omissions, and each matrix says which.</p>
</header>
<main>
  <h2>Per tool</h2>
  <table>
    <thead><tr><th>Tool</th><th>Reads</th><th>Covered</th><th>Partial</th><th>Not covered</th><th>Source</th></tr></thead>
    <tbody>
{chr(10).join("      " + row for row in summary)}
    </tbody>
  </table>

  <h2>Every technique in any of the three matrices</h2>
  <p class="lede">Each tool's matrix names the technique and says what it measures; this
  table only says whether the technique appears in that matrix as covered, partial or
  not covered.</p>
  <table>
    <thead><tr><th>Technique</th>{"".join("<th>%s</th>" % label for _, label, _, _, _, _ in tools)}</tr></thead>
    <tbody>
{chr(10).join("      " + row for row in rows)}
    </tbody>
  </table>
</main>
<footer>
  Generated by <span class="mono">scripts/build_coverage.py</span> from the three
  committed matrices; <span class="mono">--check</span> fails when this page and those
  pages disagree. A cell marked <span class="na">?</span> means the matrix was missing
  from the build, which is a fault in this page, not a coverage claim.
</footer>
</body>
</html>
"""
    return page


def _scrollable(page: str) -> str:
    """Every table scrolls in its own box; at 390 the page itself was scrolling 485px wide.

    The rule goes in with a regex, not a string replace. The first version replaced
    "table{" and this page's stylesheet writes "table {" - the wrapper landed, the
    rule did not, overflow-x computed to visible, and the served page still scrolled
    485px wide at 390 while --check passed, because --check compares the page against
    the same render that omitted the rule. The assert below is the part that would
    have caught it here rather than on a phone.
    """
    page = page.replace("<table>", '<div class="tscroll"><table>')
    page = page.replace("</table>", "</table></div>")
    page, count = re.subn(r"^\s*table\s*\{",
                          "  .tscroll{overflow-x:auto}\n  .tscroll table{min-width:520px}\n  table {",
                          page, count=1, flags=re.M)
    if not count:
        raise RuntimeError("no table rule in the coverage stylesheet; the scroll box has no overflow")
    return page


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()

    tools = [(d, label, artefact, site, matrix, read_matrix(d))
             for d, label, artefact, site, matrix in TOOLS]
    missing = [label for _, label, _, _, _, data in tools if data.get("missing")]
    if missing:
        print("cannot build coverage: matrix missing for %s under %s. Set SOCSUITE_REPOS."
              % (", ".join(missing), SIBLING), file=sys.stderr)
        # Cannot decide, so 3: 2 belongs to argparse alone.
        return 3

    # The check has to compare what the writer would write, wrapper included, or it reports the
    # page stale every time the table wrapper changes.
    page = _scrollable(render(tools))
    if args.check:
        try:
            with open(OUT, encoding="utf-8") as handle:
                current = handle.read()
        except OSError:
            print("coverage.html is missing; run scripts/build_coverage.py", file=sys.stderr)
            return 1
        if current != page:
            print("coverage.html is stale; run scripts/build_coverage.py", file=sys.stderr)
            return 1
        print("coverage.html matches the three matrices (%d technique rows)" % len(
            {t for _, _, _, _, _, d in tools for c in ("covered", "partial", "not covered")
             for t in d[c]}))
        return 0

    atomic_io.write_text(OUT, page)
    print("wrote coverage.html")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
