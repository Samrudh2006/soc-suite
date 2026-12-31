#!/usr/bin/env python3
"""Build docs.html: the one page that carries the three tools' documentation.

Everything on it is read out of the three repositories at a pinned commit and
rendered here: the three walkthroughs, the three ATT&CK matrices, the comparison
pages and the install lines. Nothing on the page is typed in by hand, so the page
cannot drift from the files it describes - and when one of those files changes,
``--check`` fails and names it.

    python3 scripts/build_docs.py            # write docs.html and docs/sources.json
    python3 scripts/build_docs.py --check     # fail if the page and its sources disagree

The sources are read with ``git show <commit>:<path>``, not off the working tree,
for the same reason ``scripts/build_console.py`` does it: an uncommitted edit in a
sibling clone must not reach a published page.

Exit codes: 0 built or current, 1 stale (the page differs from its sources), 2 the
sources could not be read (a missing clone is a fault in the build, not a pass).
"""
from __future__ import annotations

import argparse
import hashlib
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
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import build_console  # noqa: E402  - one pin table, not two
import build_coverage  # noqa: E402  - one matrix parser, not two

OUT = os.path.join(ROOT, "docs.html")
SOURCES = os.path.join(ROOT, "docs", "sources.json")

TOOLS = [
    ("loghawk", "LogHawk", "a log file", "https://samrudh2006.github.io/loghawk/"),
    ("beaconhunter", "BeaconHunter", "a packet capture", "https://samrudh2006.github.io/beaconhunter/"),
    ("phishscope", "PhishScope", "a reported message", "https://samrudh2006.github.io/PhishScope/"),
]
GITHUB = "https://github.com/Samrudh2006/%s/blob/%s/%s"
# The repository directory on disk is not always the lowercase key: PhishScope's
# clone is capitalised, and git would fail on the wrong case.
DIR = {key: build_console.PINS[key][0] for key, _, _, _ in TOOLS}

# What each tool is asked for. A file that is absent is reported as absent on the
# page rather than skipped: a section that silently disappears reads as a tool
# that has nothing to say.
WANTED = ("README.md", "docs/WALKTHROUGH.md", "docs/ATTACK-MATRIX.md", "docs/COMPARISON.md")


# ---------------------------------------------------------------- sources ----

def read_pinned(directory: str, commit: str, path: str) -> str | None:
    repo = os.path.join(build_console.SIBLING, directory)
    if not os.path.isdir(repo):
        return None
    run = subprocess.run(["git", "-C", repo, "show", f"{commit}:{path}"],
                         capture_output=True)
    if run.returncode != 0:
        return None
    return run.stdout.decode("utf-8", "replace")


def sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# ------------------------------------------------------------- markdown ----

INLINE_CODE = re.compile(r"`([^`]+)`")
BOLD = re.compile(r"\*\*([^*]+)\*\*")
ITALIC = re.compile(r"(?<![*\w])\*([^*\n]+)\*(?!\w)")
LINK = re.compile(r"\[([^\]]+)\]\(([^)\s]+)\)")
AUTOLINK = re.compile(r"&lt;(https?://[^&\s]+)&gt;")
HEADING = re.compile(r"^(#{1,6})\s+(.*)$")
BULLET = re.compile(r"^(\s*)[-*+]\s+(.*)$")
NUMBERED = re.compile(r"^(\s*)\d+[.)]\s+(.*)$")
FENCE = re.compile(r"^```(\w*)\s*$")


def _inline(text: str, rewrite) -> str:
    """Escape, then put the markup back. Code spans are protected first so a
    ``<path>`` inside backticks is not read as a link."""
    held: list[str] = []

    def hold(match: re.Match) -> str:
        held.append(html.escape(match.group(1)))
        return f"\x00{len(held) - 1}\x00"

    text = INLINE_CODE.sub(hold, text)
    text = html.escape(text, quote=False)
    text = AUTOLINK.sub(r'<a href="\1">\1</a>', text)
    text = LINK.sub(lambda m: f'<a href="{html.escape(rewrite(m.group(2)), quote=True)}">'
                             f"{m.group(1)}</a>", text)
    text = BOLD.sub(r"<strong>\1</strong>", text)
    text = ITALIC.sub(r"<em>\1</em>", text)
    text = re.sub(r"\x00(\d+)\x00", lambda m: f"<code>{held[int(m.group(1))]}</code>", text)
    return text


def md_to_html(text: str, rewrite=lambda url: url, shift: int = 1) -> str:
    """The subset of Markdown these files use: headings, paragraphs, fences,
    tables, lists, blockquotes and rules. Anything else stays literal, which is
    the safe direction for a page that must not invent structure."""
    out: list[str] = []
    lines = text.split("\n")
    index = 0
    while index < len(lines):
        line = lines[index]
        if FENCE.match(line):
            language = FENCE.match(line).group(1)
            index += 1
            block: list[str] = []
            while index < len(lines) and not FENCE.match(lines[index]):
                block.append(lines[index])
                index += 1
            index += 1
            cls = f' class="language-{language}"' if language else ""
            out.append(f"<pre><code{cls}>{html.escape(chr(10).join(block))}</code></pre>")
            continue
        if not line.strip():
            index += 1
            continue
        heading = HEADING.match(line)
        if heading:
            # Shifted past this page's own sections: an embedded document's "#"
            # is a subsection here, not a section competing with "Walkthroughs".
            level = min(6, len(heading.group(1)) + shift)
            out.append(f"<h{level}>{_inline(heading.group(2), rewrite)}</h{level}>")
            index += 1
            continue
        if re.match(r"^\s*(---|\*\*\*|___)\s*$", line):
            out.append("<hr>")
            index += 1
            continue
        if line.lstrip().startswith("|") and index + 1 < len(lines) \
                and re.match(r"^\s*\|?[\s:|-]+\|[\s:|-]*$", lines[index + 1]):
            header = [c.strip() for c in line.strip().strip("|").split("|")]
            index += 2
            rows: list[list[str]] = []
            while index < len(lines) and lines[index].lstrip().startswith("|"):
                rows.append([c.strip() for c in lines[index].strip().strip("|").split("|")])
                index += 1
            head = "".join(f"<th>{_inline(c, rewrite)}</th>" for c in header)
            body = "".join("<tr>" + "".join(f"<td>{_inline(c, rewrite)}</td>" for c in row)
                           + "</tr>" for row in rows)
            out.append(f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>")
            continue
        if line.lstrip().startswith(">"):
            quote: list[str] = []
            while index < len(lines) and lines[index].lstrip().startswith(">"):
                quote.append(lines[index].lstrip()[1:].strip())
                index += 1
            out.append(f"<blockquote><p>{_inline(' '.join(quote), rewrite)}</p></blockquote>")
            continue
        bullet = BULLET.match(line)
        numbered = NUMBERED.match(line)
        if bullet or numbered:
            ordered = bool(numbered)
            pattern = NUMBERED if ordered else BULLET
            items: list[str] = []
            while index < len(lines):
                match = pattern.match(lines[index])
                if not match:
                    if lines[index].strip() and lines[index].startswith("  ") and items:
                        items[-1] += " " + lines[index].strip()
                        index += 1
                        continue
                    break
                items.append(match.group(2).strip())
                index += 1
            tag = "ol" if ordered else "ul"
            out.append(f"<{tag}>" + "".join(f"<li>{_inline(i, rewrite)}</li>" for i in items)
                       + f"</{tag}>")
            continue
        paragraph = [line.strip()]
        index += 1
        while index < len(lines) and lines[index].strip() \
                and not FENCE.match(lines[index]) and not HEADING.match(lines[index]) \
                and not BULLET.match(lines[index]) and not NUMBERED.match(lines[index]) \
                and not lines[index].lstrip().startswith(("|", ">")):
            paragraph.append(lines[index].strip())
            index += 1
        out.append(f"<p>{_inline(' '.join(paragraph), rewrite)}</p>")
    return "\n".join(out)


_PATH_CACHE: dict[tuple[str, str], set[str]] = {}


def repo_paths(directory: str, commit: str) -> set[str]:
    """Every path in the repository at that commit, so a relative link can be
    resolved the way the author meant it. These files write ``samples/x.txt``
    meaning the repository root, not a ``docs/samples/`` directory that does not
    exist; guessing one convention would send readers to a 404."""
    key = (directory, commit)
    if key not in _PATH_CACHE:
        repo = os.path.join(build_console.SIBLING, directory)
        run = subprocess.run(["git", "-C", repo, "ls-tree", "-r", "--name-only", commit],
                             capture_output=True)
        _PATH_CACHE[key] = set(run.stdout.decode("utf-8", "replace").split()) \
            if run.returncode == 0 else set()
    return _PATH_CACHE[key]


def link_rewriter(directory: str, commit: str, source_path: str):
    """Relative links in a rendered file point at a path that only exists inside
    that repository, so they are resolved against the repository and sent to the
    same commit on GitHub. A link to a heading stays on this page."""
    base = os.path.dirname(source_path)
    known = repo_paths(directory, commit)

    def rewrite(url: str) -> str:
        if re.match(r"^(https?:|mailto:|#|/)", url):
            return url
        target, _, anchor = url.partition("#")
        from_root = os.path.normpath(target).replace(os.sep, "/")
        from_file = os.path.normpath(os.path.join(base, target)).replace(os.sep, "/")
        resolved = from_root if from_root in known else from_file
        link = GITHUB % (directory, commit, resolved)
        return f"{link}#{anchor}" if anchor else link
    return rewrite


# ---------------------------------------------------------------- install ----

INSTALL_PREFIXES = ("pip install", "pip3 install", "python -m pip install", "python3 -m pip install",
                    "docker pull", "docker run", "uvx ", "uv tool install")


def install_lines(readme: str) -> list[str]:
    """The install commands the README itself gives.

    A README that shows a container before the package, or a source checkout
    before either, would otherwise put a docker line or `pip install -e .` on the
    page as the way to install the tool: true for one reader, wrong for everyone
    else. So the published package wins, the container is the fallback, and a
    continuation line (a trailing backslash) is left out rather than printed
    dangling.
    """
    if not readme:
        return []
    blocks: list[list[str]] = []
    block: list[str] = []
    inside = False
    for line in readme.split("\n"):
        if FENCE.match(line):
            if inside:
                blocks.append(block)
            inside = not inside
            block = []
            continue
        if inside:
            block.append(line)
    if inside:
        blocks.append(block)

    def lines_of(block: list[str]) -> list[str]:
        return [l.strip() for l in block
                if l.strip().startswith(INSTALL_PREFIXES) and not l.strip().endswith("\\")]

    pip_prefixes = ("pip install", "pip3 install", "python -m pip install", "python3 -m pip install")

    def first(predicate):
        for block in blocks:
            picked = [l for l in lines_of(block) if predicate(l)]
            if picked:
                return picked
        return []

    # The plain package install first: "loghawk[ion]" is an add-on, and a
    # container line is a fallback for someone who does not want the package.
    return (first(lambda l: l.startswith(pip_prefixes) and "[" not in l)
            or first(lambda l: l.startswith(pip_prefixes))
            or first(lambda l: l.startswith(INSTALL_PREFIXES)))


# ------------------------------------------------------------------- page ----

STYLE = """  :root { --ink:#14181d; --muted:#5a6672; --line:#d6dbe1; --bg:#fbfcfd; --accent:#1f4d7a;
          --code-bg:#f1f4f7; --code-inline:#eef1f4; --ok:#155724; --part:#7a5b00; --bad:#8c1d18; }
  * { box-sizing:border-box; }
  body { margin:0; background:var(--bg); color:var(--ink);
         font:15px/1.6 -apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif; }
  header, main, footer { max-width:1000px; margin:0 auto; padding:0 20px; }
  header { padding-top:34px; }
  h1 { font-size:26px; margin:0 0 8px; letter-spacing:-.01em; }
  .lede { color:var(--muted); margin:0 0 6px; max-width:78ch; }
  h2 { font-size:20px; margin:38px 0 6px; padding-top:10px; border-top:1px solid var(--line); }
  h3 { font-size:17px; margin:26px 0 8px; }
  h4, h5, h6 { font-size:15px; margin:20px 0 6px; }
  table { width:100%; border-collapse:collapse; font-size:14px; margin:10px 0 14px; }
  th,td { text-align:left; padding:7px 9px; border-bottom:1px solid var(--line); vertical-align:top; }
  th { font-size:12px; text-transform:uppercase; letter-spacing:.05em; color:var(--muted); }
  pre { background:var(--code-bg); border:1px solid var(--line); border-radius:6px; padding:11px 13px;
        overflow-x:auto; font-size:13px; line-height:1.5; }
  code { font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:13px; }
  p code, li code, td code { background:var(--code-inline); padding:1px 4px; border-radius:3px; }
  blockquote { margin:10px 0; padding:2px 14px; border-left:3px solid var(--line); color:var(--muted); }
  .mono { font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:13px; }
  .yes { color:var(--ok); } .part { color:var(--part); } .no { color:var(--bad); } .na { color:var(--muted); }
  .tool { margin:26px 0 0; }
  .tag { display:inline-block; font-size:12px; color:var(--muted); border:1px solid var(--line);
         border-radius:999px; padding:1px 9px; margin-left:8px; vertical-align:2px; }
  details { margin:10px 0 0; }
  summary { cursor:pointer; color:var(--accent); font-size:14px; }
  footer { padding:24px 20px 50px; color:var(--muted); font-size:13px; }
  a { color:var(--accent); }"""


def coverage_section(matrices: dict, pins: dict) -> str:
    tools = [(directory, label, artefact, site, matrix_url, matrices[directory])
             for directory, label, artefact, site, matrix_url in build_coverage.TOOLS]
    techniques: set[str] = set()
    for _, _, _, _, _, data in tools:
        if not data.get("missing"):
            for claim in ("covered", "partial", "not covered"):
                techniques.update(data[claim])
    rows = []
    for technique in sorted(techniques):
        cells = []
        for _, _, _, _, _, data in tools:
            if data.get("missing"):
                cells.append('<td class="na">?</td>')
            elif technique in data["covered"]:
                cells.append('<td class="yes">covered</td>')
            elif technique in data["partial"]:
                cells.append('<td class="part">partial</td>')
            else:
                cells.append('<td class="no">not covered</td>')
        rows.append(f'<tr><td class="mono">{technique}</td>{"".join(cells)}</tr>')
    summary = []
    for _, label, artefact, site, matrix_url, data in tools:
        if data.get("missing"):
            summary.append(f'<tr><td><a href="{site}">{label}</a></td><td>{artefact}</td>'
                           '<td colspan="3" class="no">matrix missing in this build</td>'
                           f'<td><a href="{matrix_url}">matrix</a></td></tr>')
        else:
            summary.append(
                f'<tr><td><a href="{site}">{label}</a></td><td>{artefact}</td>'
                f'<td class="yes">{len(data["covered"])}</td>'
                f'<td class="part">{len(data["partial"])}</td>'
                f'<td class="no">{len(data["not covered"])}</td>'
                f'<td><a href="{matrix_url}">matrix</a></td></tr>')
    covered_any = len({t for _, _, _, _, _, d in tools if not d.get("missing")
                       for t in d["covered"]})
    heads = "".join(f"<th>{label}</th>" for _, label, _, _, _, _ in tools)
    return f"""<h2 id="coverage">Coverage: what each tool claims, and what it does not</h2>
<p class="lede">Each tool publishes its own ATT&amp;CK matrix, generated from its own mapping
and its own measurements. This table is those three pages read together, so a technique one
tool covers and another does not is visible in one row. {covered_any} technique(s) are covered
by at least one tool. The full matrix for each tool follows the table, unedited.</p>
<table><thead><tr><th>Tool</th><th>Reads</th><th>Covered</th><th>Partial</th><th>Not covered</th><th>Source</th></tr></thead>
<tbody>{"".join(summary)}</tbody></table>
<table><thead><tr><th>Technique</th>{heads}</tr></thead><tbody>{"".join(rows)}</tbody></table>"""


def build() -> tuple[str, dict]:
    pins = {name: build_console.PINS[name][1] for name, _, _, _ in TOOLS}

    texts: dict[tuple[str, str], str | None] = {}
    record: dict = {"generated_by": "scripts/build_docs.py", "tools": {}}
    for key, label, _, _ in TOOLS:
        directory = DIR[key]
        record["tools"][directory] = {"commit": pins[key], "label": label, "files": {}}
        for path in WANTED:
            text = read_pinned(directory, pins[key], path)
            texts[(key, path)] = text
            if text is not None:
                record["tools"][directory]["files"][path] = {
                    "sha256": sha(text), "bytes": len(text.encode("utf-8"))}

    missing = [f"{d}/{p}" for (d, p), text in texts.items() if text is None and p in
               ("README.md", "docs/WALKTHROUGH.md", "docs/ATTACK-MATRIX.md")]
    if missing:
        raise FileNotFoundError(
            "cannot read %s under %s. Set SOCSUITE_REPOS to the directory that holds "
            "the three clones." % (", ".join(sorted(missing)), build_console.SIBLING))

    install = ['<h2 id="install">Install</h2>',
               '<p class="lede">The commands each README gives, read out of the README at '
               'the pinned commit rather than retyped here.</p>',
               "<table><thead><tr><th>Tool</th><th>Install</th></tr></thead><tbody>"]
    for directory, label, _, _ in TOOLS:
        lines = install_lines(texts[(directory, "README.md")] or "")
        if lines:
            body = "<br>".join(f"<code>{html.escape(line)}</code>" for line in lines)
        else:
            body = '<span class="no">no install command found in the README</span>'
        install.append(f"<tr><td>{label}</td><td>{body}</td></tr>")
    # The hub's own file is read from this repository, not from a sibling clone:
    # in CI the hub is the checkout and there is no directory called "hub" under
    # SOCSUITE_REPOS, so reading it there silently dropped the socsuite row and
    # made the page differ from the committed one.
    own = os.path.join(ROOT, "README-socsuite.md")
    own_text = open(own, encoding="utf-8").read() if os.path.exists(own) else None
    if own_text is None:
        raise FileNotFoundError("cannot read %s: the page carries its install line." % own)
    record["hub"] = {"path": "README-socsuite.md", "sha256": sha(own_text),
                     "bytes": len(own_text.encode("utf-8"))}
    socsuite = install_lines(own_text)
    if socsuite:
        install.append("<tr><td>All three</td><td>"
                       + "<br>".join(f"<code>{html.escape(line)}</code>" for line in socsuite)
                       + "</td></tr>")
    install.append("</tbody></table>")

    walkthroughs = ['<h2 id="walkthroughs">The three walkthroughs</h2>',
                    '<p class="lede">One shift per tool, in the order the commands would be '
                    'run, rendered from each repository\'s own <span class="mono">docs/'
                    'WALKTHROUGH.md</span>.</p>']
    for directory, label, artefact, site in TOOLS:
        text = texts[(directory, "docs/WALKTHROUGH.md")]
        rewrite = link_rewriter(DIR[directory], pins[directory], "docs/WALKTHROUGH.md")
        walkthroughs.append(f'<div class="tool"><h3 id="walk-{directory}">{label}'
                            f'<span class="tag">{artefact}</span></h3>')
        walkthroughs.append(md_to_html(text, rewrite, shift=2) if text else
                            '<p class="no">walkthrough missing at this pin</p>')
        walkthroughs.append(f'<p class="lede"><a href="{site}">Try it on the {label} site</a>'
                            f' &middot; <a href="{GITHUB % (DIR[directory], pins[directory], "docs/WALKTHROUGH.md")}">'
                            "source file</a></p></div>")

    comparisons = ['<h2 id="comparisons">Comparisons with other tools</h2>',
                   '<p class="lede">Measured against other tools on the same input, including '
                   'where the other tool wins. A tool with no comparison page says so here '
                   'rather than being left out.</p>']
    for directory, label, _, _ in TOOLS:
        text = texts[(directory, "docs/COMPARISON.md")]
        comparisons.append(f'<div class="tool"><h3 id="compare-{directory}">{label}</h3>')
        if text:
            comparisons.append(md_to_html(text, link_rewriter(DIR[directory], pins[directory],
                                                              "docs/COMPARISON.md"), shift=2))
        else:
            comparisons.append('<p class="no">This tool has no comparison page at this pin. '
                               'Its measured baseline comparison is in its README and in '
                               '<span class="mono">docs/METHOD.md</span>.</p>')
        comparisons.append(evidence_note(directory))
        comparisons.append(pin_note(directory))
        comparisons.append("</div>")

    matrices_html = []
    for directory, label, _, _ in TOOLS:
        text = texts[(directory, "docs/ATTACK-MATRIX.md")]
        matrices_html.append(f'<details><summary>{label} matrix, in full</summary>'
                             + (md_to_html(text, link_rewriter(DIR[directory], pins[directory],
                                                               "docs/ATTACK-MATRIX.md"), shift=2)
                                if text else '<p class="no">matrix missing at this pin</p>')
                             + "</details>")

    source_rows = "".join(
        f'<tr><td>{label}</td><td class="mono">{pins[d]}</td>'
        f'<td class="mono">{", ".join(sorted(record["tools"][DIR[d]]["files"]))}</td></tr>'
        for d, label, _, _ in TOOLS)

    page = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>LogHawk, BeaconHunter and PhishScope: documentation</title>
<style>
{STYLE}
</style>
</head>
<body>
<header>
  <h1>Three tools, one documentation page</h1>
  <p class="lede">LogHawk reads logs, BeaconHunter reads packet captures, PhishScope reads
  reported mail. This page is built from their committed files: the three walkthroughs, the
  three ATT&amp;CK matrices, the comparison pages and the install lines are read out of each
  repository at the commit named below and rendered here. Nothing on it is typed by hand, and
  <span class="mono">scripts/build_docs.py --check</span> fails when a source file and this page
  disagree.</p>
  <p class="lede">The console that runs all three in one browser tab is at
  <a href="console.html">console.html</a>; the coverage page on its own is at
  <a href="coverage.html">coverage.html</a>.</p>
</header>
<main>
{"".join(install)}

{coverage_section({DIR[d]: build_coverage.read_matrix(DIR[d]) for d, _, _, _ in TOOLS}, pins)}
{"".join(matrices_html)}

{"".join(walkthroughs)}

{"".join(comparisons)}
</main>
<footer>
  <p>Built by <span class="mono">scripts/build_docs.py</span> from
  <span class="mono">git show &lt;commit&gt;:&lt;path&gt;</span> in each repository. Sources and
  hashes are in <span class="mono">docs/sources.json</span>.</p>
  <table><thead><tr><th>Tool</th><th>Pinned commit</th><th>Files read</th></tr></thead>
  <tbody>{source_rows}</tbody></table>
</footer>
</body>
</html>
"""
    return page, record


def pin_note(directory: str) -> str:
    """Say, beside the text itself, when this page is rendering an older file.

    A comparison page is rendered from the tool's repository at the console pin,
    not at its origin/main. While a pin is held - because the console has not
    been driven on the engine behind it - the source tree can say something this
    page does not yet say. On 2026-12-29 that was exactly the case: beaconhunter's
    COMPARISON.md had been corrected in its own repo and this page still carried
    the sentences the correction removed. A reader deserves to know which of the
    two they are reading, so the hold is printed here, not only in a build log.
    """
    hold = build_console.PIN_HOLD.get(directory)
    if not hold:
        return ""
    held_on = hold.get("held_since", "")
    why = hold.get("reason", "")
    releases = hold.get("unblocked_by", "")
    return ('<p class="no">Held pin: this section is rendered from the source repository at '
            'the console pin, and that pin has been held since %s - %s. It releases when %s. '
            'The repository may say something this page does not say yet, and the console is '
            'not claiming to run the engine behind it.</p>'
            % (html.escape(held_on), html.escape(why), html.escape(releases)))


def evidence_note(directory: str) -> str:
    """What the console was driven on, straight from the record.

    A comparison that only ever shows attack captures is missing the half a
    reader needs to trust the other half, so the clean run is printed beside it
    when PROVEN.json carries one.
    """
    path = os.path.join(ROOT, "console", "PROVEN.json")
    try:
        with open(path, encoding="utf-8") as handle:
            consoles = json.load(handle)["consoles"]
    except (OSError, ValueError, KeyError):
        return ""
    entry = consoles.get(directory)
    if not entry:
        return ""
    pairs = list(zip(entry.get("inputs") or [], entry.get("results") or []))
    if len(pairs) < 2:
        return ""
    rows = "".join("<li>%s &rarr; %s</li>" % (html.escape(i), html.escape(r)) for i, r in pairs)
    return ('<p class="no">Driven on %d inputs at <span class="mono">%s</span>:'
            '<ul>%s</ul></p>' % (len(pairs), html.escape(entry.get("commit", "")), rows))


def _scrollable(page: str) -> str:
    """Put every table in its own scroll container.

    Measured at a 390 layout viewport, docs.html scrolled 1002px wide and fifteen tables rendered
    up to 982px, so a phone reader got a page that slides sideways. A table cannot reflow into
    390px without losing its columns; it can scroll inside its own box while the page stays put.
    """
    page = page.replace("<table>", '<div class="tscroll"><table>')
    page = page.replace("</table>", "</table></div>")
    page, count = re.subn(r"^\s*table\s*\{",
                          "  .tscroll{overflow-x:auto;-webkit-overflow-scrolling:touch}\n"
                          "  .tscroll table{min-width:520px}\n"
                          "  table {", page, count=1, flags=re.M)
    if not count:
        raise RuntimeError("no table rule in the docs stylesheet; the scroll box has no overflow")
    return page


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()

    try:
        page, record = build()
    except FileNotFoundError as exc:
        print(str(exc), file=sys.stderr)
        # An input that is not there is "cannot decide", so 3; 2 belongs to argparse alone.
        return 3

    sources_text = json.dumps(record, indent=1, sort_keys=True) + "\n"
    # The page that lands on disk is the scrollable one; comparing --check against
    # the unwrapped render made this guard fail on every correct state after the
    # tables were given their own scroll boxes. One variable, both branches.
    final = _scrollable(page)
    if args.check:
        stale = []
        for path, fresh in ((OUT, final), (SOURCES, sources_text)):
            current = open(path, encoding="utf-8").read() if os.path.exists(path) else ""
            if current != fresh:
                stale.append(os.path.relpath(path, ROOT))
        if stale:
            print("docs.html is stale: %s. Run python3 scripts/build_docs.py."
                  % ", ".join(stale), file=sys.stderr)
            return 1
        print("docs.html matches its sources")
        return 0

    atomic_io.write_text(OUT, final)
    os.makedirs(os.path.dirname(SOURCES), exist_ok=True)
    atomic_io.write_text(SOURCES, sources_text)
    print(f"wrote {os.path.relpath(OUT, ROOT)} ({len(page)} bytes) and "
          f"{os.path.relpath(SOURCES, ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
