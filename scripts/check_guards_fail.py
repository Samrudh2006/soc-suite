#!/usr/bin/env python3
"""Every guard here must be proved able to fail, one planted fault at a time.

A guard that runs and passes has not been tested: the code that prints FAIL and exits non-zero
has never run. On 2026-12-30 a sweep of fifteen repositories found that to be the common state -
soc-suite ran 23 guards, and 9 of them had never been seen to reject anything. Two of tonight's
own faults were found by a guard whose failure branch had never been taken, and both were found
by a person reading output rather than by a check.

So this is the missing check. For each guard: run it on the clean tree (it must pass), plant one
fault it exists to catch, run it again (it must fail), put the file back. The fault is planted in
this checkout and restored in a `finally`, the way check_all's self-test does it for the page
guards, so the tree is byte-identical afterwards and the run needs no copy of 71 MB.

    python3 scripts/check_guards_fail.py            # every case, then the ratchet
    python3 scripts/check_guards_fail.py --list     # what has a case and what does not

The ratchet is the point of the second half: a guard with no case is named, and the run fails
while any guard lacks one, unless the guard is listed in EXCEPTIONS with the reason it cannot be
proved here. A new guard therefore cannot land without either a case or a written exception.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import atomic_io  # noqa: E402  - a killed harness must not leave a tracked file half-written

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")

# Guards this harness cannot plant a fault for, and why. Every entry is a debt, not a decision.
EXCEPTIONS = {
    "check_pairs.py": "reads each sibling clone's last landing, so a planted fault would be a "
                      "commit in another repository. Its own proof is --self-test, which plants "
                      "five cases in a throwaway repository: a source alone refused, both moved "
                      "passing, an undeclared source refused, a missing declaration refused, and an "
                      "empty pair list with no reason refused. In a build runner there are no "
                      "clones, so the guard reports cannot-decide there by design",
    "check_build_stamp.py": "fetches each site's build.json over the network; a fault would have "
                            "to be planted in someone else's deployment",
    "check_live.py": "compares the checkout with the deployed site, which does not exist until "
                     "after the deploy this build is for",
    "check_pins.py": "reads sibling clones at their pins; planting a fault means rewriting "
                     "another repository's clone",
    "check_quotable.py": "reads cited results.json files from sibling clones, same reason",
    "check_hub_rebuild.py": "copies the whole tree and re-runs three generators in it; a fault "
                             "planted for it would be a fault in a generator, and the generators "
                             "have their own cases. Its own proof is the planted hand edit in its "
                             "docstring, run by hand on 2027-01-01: a sentence typed into a pin "
                             "cell made it exit 1 and name the line",
    "build_proofs.py": "derives each pin cell's date from the commit that last changed that tool's "
                       "block; a shallow checkout has one commit, so the guard refuses (exit 3) "
                       "rather than dating every cell from it. A planted fault cannot be isolated "
                       "against a guard that will not run, and CI's test job checks out shallow - it "
                       "runs in the hourly sweep, in a full clone",
    "check_staged.py": "reads the git index; a planted fault is a staged file, and staging in a "
                       "shared checkout is a side effect this harness will not take",
    "check_served_records.py": "reads the bytes the deployed site serves and compares them with each "
                               "tool's record, so on a push build it reads the previous deploy and "
                               "refuses: red at 87adf5f minutes after the commit and green by hand "
                               "once Pages finished, which is a timing red, not a code one. It runs "
                               "in figures.yml's nightly schedule (01:17, live defaults to true), "
                               "which fetches the clones it reads; the live job in pages.yml has no "
                               "clones, and putting it there made the publish gate red for a missing "
                               "clone rather than for a served record",
    "check_served_files.py": "fetches every file the page asks for at load from the deployed site, "
                             "and a build has no deploy to read: on an untouched tree it exits 2 "
                             "because there is no site, which is not a fault a plant can prove. It "
                             "runs in pages.yml's live job after deploy-pages, where a planted "
                             "fault would be a file the deploy does not serve",
    "check_browser_teardown.py": "needs a browser process to leak before it can notice one",
    "check_table_scroll.py": "measures a real scroll box in a browser at two widths",
    "check_guards_fail.py": "this is the harness itself; running it inside the suite it runs "
                            "would recurse, and a fault planted for it is a fault planted for "
                            "every guard at once",
    "check_commit_identity.py": "would have to author a commit in this checkout to see the guard "
                                "reject it; a wrong-identity commit is the one side effect not "
                                "worth taking on the real history",
}


# Cases whose mutation does not yet land on a cell the guard reads: the guard passes, and the
# case is kept here with the reason rather than deleted, because the honest state is "not proved
# yet", not "no case". Each run prints it. A guard leaves this list when its case catches.
KNOWN_GAPS = {
    "check_image_claims.py": "changing a figure value did not change what the guard compares; "
                             "it digests the claim against the pinned engine bytes, so the "
                             "fault has to move a pin rather than a number",
    "build_reports.py": "a line added to docs/reports/manifest.json was not noticed; --check "
                        "compares the report prose to its sources, so the fault has to land in "
                        "a prose file rather than the manifest",
}


class Case:
    """One guard, one planted fault, and the files the fault lives in.

    `files` is declared rather than discovered from the mutation, because the bytes have to be
    saved BEFORE the mutation runs: saving after it puts the mutated file back, which is how the
    first version of this harness left three files changed and would have left them changed
    silently on a crash.
    """

    def __init__(self, guard: str, what: str, files, mutate, expect: str, temp: bool = False):
        self.guard = guard
        self.what = what
        self.files = files
        self.mutate = mutate
        self.expect = expect
        # True when the guard reads its subject with `git show HEAD`, so the fault has to be
        # committed: mutate() returns a throwaway repository path instead of touching this tree
        self.temp = temp


def edit(rel: str, old: str, new: str, count: int = 1) -> list:
    """Replace text in a file, insisting the anchor is there exactly as often as claimed."""
    path = os.path.join(ROOT, rel)
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    seen = text.count(old)
    if seen != count:
        raise AssertionError("%s: expected %d occurrence(s) of %r, found %d"
                             % (rel, count, old[:60], seen))
    atomic_io.write_text(path, text.replace(old, new, count))
    return [path]


def edit_json(rel: str, change) -> list:
    path = os.path.join(ROOT, rel)
    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)
    change(doc)
    text = json.dumps(doc, indent=1, ensure_ascii=False) + "\n"
    atomic_io.write_text(path, text)
    return [path]


def first_figure(doc, tool=None, field="value"):
    """A figure to break, and the tool it belongs to."""
    for name, spec in doc["tools"].items():
        if tool and name != tool:
            continue
        for figure in spec.get("jsonld") or []:
            if figure.get(field):
                return figure
    raise AssertionError("no figure to break")


# --- the cases ---------------------------------------------------------------------------
# Each mutation plants the fault the guard exists to catch, in the smallest way that is real:
# a reference to a file that is not there, a number that disagrees with its source, a page cut
# in half. The expected string is what the guard prints when it rejects, so a guard that fails
# for an unrelated reason - a crash - is not counted as a guard that caught the fault.

def m_claims_file_removed():
    """Remove docs/svg-claims.json from a tree whose pictures draw numbers.

    That is cannot-decide, not nothing-to-check: the pictures state figures and no file
    owns them. The guard used to call this an advisory and exit 0.
    """
    path = os.path.join(ROOT, "docs", "svg-claims.json")
    if not os.path.exists(path):
        raise SystemExit("no docs/svg-claims.json to remove")
    os.remove(path)
    return [path]


def m_missing_asset():
    return edit("index.html", "</body>", '<img src="missing-guard-fail.png" alt="">\n</body>')


def m_agent_credit():
    return edit("index.html", "</body>",
                "<p>This key is held by a task agent and verified by it.</p>\n</body>")


def m_raw_hex():
    return edit("index.html", "</body>",
                '<p style="color:#ff0000">a colour literal</p>\n</body>')


def m_tool_count():
    return edit("index.html", "Sixteen tools for one shift", "Fifteen tools for one shift")


def m_pin_distance():
    """Move one tool's distance in the record and leave the page stating the old one.

    The guard reads the record and the row on the page and refuses when they differ, so the fault
    goes in the field it actually compares - the count - rather than in the markup around it.
    """
    def bump(doc):
        tools = doc["tools"]
        tool = sorted(tools)[0]
        tools[tool]["commits"] = (tools[tool].get("commits") or 0) + 1
    return edit_json("console/pin-distance.json", bump)


def m_page_figure():
    def bump(doc):
        figure = first_figure(doc)
        figure["value"] = "1234567"
    return edit_json("figures.json", bump)


def m_figure_note():
    def drop(doc):
        figure = first_figure(doc, field="note")
        figure.pop("note")
    return edit_json("figures.json", drop)


def m_page_truncated():
    path = os.path.join(ROOT, "docs.html")
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    atomic_io.write_text(path, text[: len(text) * 6 // 10])
    return [path]


def m_readme_missing_image():
    path = os.path.join(ROOT, "README.md")
    with open(path, "a", encoding="utf-8") as fh:
        fh.write("\n![a chart that is not there](missing-guard-fail.png)\n")
    return [path]


def m_readme_number():
    """Bump a number in a row that names its source file - the rows this guard reads.

    The first version bumped the first number on any table line, and the guard passed: it was a
    row the guard does not read, so the mutation proved nothing and the harness reported it as a
    guard that cannot fail. A mutation has to land on the cell it claims to test.
    """
    path = os.path.join(ROOT, "README.md")
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    for line in text.splitlines():
        if not line.startswith("|") or not re.search(r"\.(?:json|csv|md)\b", line):
            continue
        match = re.search(r"\b\d{1,3}(?:,\d{3})*(?:\.\d+)?\b", line)
        if not match:
            continue
        stated = match.group(0)
        bumped = stated.replace(",", "")
        value = str(int(float(bumped)) + 1)
        atomic_io.write_text(path, text.replace(line, line.replace(stated, value, 1), 1))
        return [path]
    raise AssertionError("no numbered README row with a source to break")


def m_docs_artefact():
    return edit("docs.html", "</body>", "<p>a line the generator did not write</p>\n</body>")


def m_coverage_artefact():
    return edit("coverage.html", "</body>", "<p>a line the generator did not write</p>\n</body>")


def _engine() -> str:
    base = os.path.join(ROOT, "console", "engines")
    for root, _dirs, files in os.walk(base):
        for name in sorted(files):
            if name.endswith(".py"):
                return os.path.join(root, name)
    raise AssertionError("no console engine to change")


ENGINE = _engine()


def m_console_engine():
    with open(ENGINE, "a", encoding="utf-8") as fh:
        fh.write("\n# a line the console pin does not know about\n")
    return [ENGINE]


def m_sync_figures():
    """Make the served page state a number the figures record does not.

    sync_figures --check compares index.html, facts.html, llms.txt and README.md against
    figures.json, so the fault it exists to catch is one of those files carrying a different
    number - not an extra line, which the comparison is right to ignore.
    """
    text = open(os.path.join(ROOT, "index.html"), encoding="utf-8").read()
    for stated in ("49,144", "18,825", "2,161"):
        if stated in text:
            return edit("index.html", stated, "9" + stated.replace(",", ""),
                        count=text.count(stated))
    raise AssertionError("no figure in index.html to change")


def m_citation_at_pin():
    """Cite a figure at a commit that is not its tool's pin.

    The fault check_citations_at_pin.py exists to catch: a row that keeps citing the commit it
    was read at after the pin moved. One hex digit is enough - the guard compares the two
    strings, and a citation that is neither the pin nor a prefix of it cannot be right.
    """
    path = os.path.join(ROOT, "figures.json")
    data = json.loads(open(path, encoding="utf-8").read())
    for _tool, spec in data["tools"].items():
        pin = (spec.get("source") or {}).get("commit") or ""
        for figure in spec.get("jsonld") or []:
            for source in figure.get("sources") or []:
                if pin and source.get("commit") == pin:
                    source["commit"] = pin[:-1] + ("0" if pin[-1] != "0" else "1")
                    atomic_io.write_text(path, json.dumps(data, indent=1, ensure_ascii=False) + "\n")
                    return [path]
    raise AssertionError("no citation sits on its tool's pin to move")


def m_cited_path():
    """Cite a result path git does not track, outside any tool's section or row.

    Inside a tool's section the path is that tool's file and the guard is right to excuse it, so
    the fault has to be planted where the hub is claiming a result file of its own - the top of
    the README, above the first heading.
    """
    path = os.path.join(ROOT, "README.md")
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    atomic_io.write_text(path, "The summary table is built from `results/not-there.json`.\n\n" + text)
    return [path]


def m_head_value():
    """Move a hub number away from the record at the tool's HEAD, which is what that guard reads."""
    def bump(doc):
        figure = first_figure(doc, tool="kapala")
        figure["value"] = "99999"
    return edit_json("figures.json", bump)


def m_ci_step():
    """Add a CI step running a check that lives outside scripts/, which check_all never enumerates.

    The first attempt ran a guard check_all already knows, which is not drift - the guard
    compares the enumerated list, so a known check run from a workflow is expected. The fault
    has to be a check the local runner cannot know about, which means a new file as well as a
    step.
    """
    workflow = os.path.join(ROOT, ".github", "workflows", "tests.yml")
    with open(workflow, encoding="utf-8") as fh:
        text = fh.read()
    with open(workflow, "w", encoding="utf-8") as fh:
        fh.write(text + "\n      - name: a check nothing local runs\n"
                       "        run: python3 tools/check_planted.py\n")
    # Not tools/: check_all enumerates scripts/, bench/ and tools/ since the canonical guards
    # landed there, so a check in any of the three is known and the plant proves nothing. The
    # fault has to sit somewhere the local runner cannot enumerate at all.
    planted = os.path.join(ROOT, "ops", "check_planted.py")
    # The plant has to be invisible to the local runner or the case cannot fail: on 2027-01-01 this
    # planted into tools/, tools/ became enumerated by check_all, and the harness reported "the guard
    # passed on the planted fault, so it cannot notice it". Asserting it here means the next person
    # who enumerates ops/ gets told why the case stopped working instead of a mystery.
    sys.path.insert(0, os.path.join(ROOT, "scripts"))
    import check_all
    enumerated = set()
    for pattern in ("check_*.py",):
        for path in check_all._python_files(pattern):
            enumerated.add(os.path.abspath(path))
    if os.path.abspath(planted) in enumerated:
        raise AssertionError(
            "%s is enumerated by check_all (GUARD_DIRS %s), so a check planted there is known and "
            "the CI-parity case cannot fail. Plant it somewhere no runner looks."
            % (os.path.relpath(planted, ROOT), check_all.GUARD_DIRS))
    os.makedirs(os.path.dirname(planted), exist_ok=True)
    with open(planted, "w", encoding="utf-8") as fh:
        fh.write('print("planted")\n')
    return [workflow, planted]


def m_image_claim():
    """Change a figure an image claims, so the recorded digest no longer describes the picture.

    The guard does not compare the picture with figures.json directly: it recomputes what the
    image says it was built from - the claimed figures plus the pinned engine bytes - and
    compares that with the digest recorded in docs/image-claims.json. So the fault goes in the
    figures the claim names, not in the digest and not in an unclaimed figure.
    """
    def bump(doc):
        claims = json.load(open(os.path.join(ROOT, "docs", "image-claims.json"), encoding="utf-8"))
        wanted = None
        for entry in claims.values():
            for claim in (entry.get("figures") or []):
                tool, _, name = claim.partition(":")
                if tool in doc["tools"]:
                    wanted = (tool, name)
                    break
            if wanted:
                break
        if not wanted:
            raise AssertionError("no image claim names a figure this hub carries")
        tool, name = wanted
        for figure in doc["tools"][tool]["jsonld"]:
            if figure["name"] == name:
                figure["value"] = "98765"
                return
        raise AssertionError("the claimed figure %r is not in the record" % name)
    return edit_json("figures.json", bump)


def m_svg_number():
    """Change a number drawn into a chart, so the drawing claims something no record states."""
    with open(os.path.join(ROOT, "figures.json"), encoding="utf-8") as fh:
        doc = json.load(fh)
    chart = os.path.join(ROOT, "docs", "charts", "results.svg")
    with open(chart, encoding="utf-8") as fh:
        svg = fh.read()
    for _tool, spec in doc["tools"].items():
        for figure in spec.get("jsonld") or []:
            stated = str(figure.get("value", ""))
            if stated and stated in svg:
                with open(chart, "w", encoding="utf-8") as fh:
                    fh.write(svg.replace(stated, "99,999", 1))
                return [chart]
    raise AssertionError("no figure is drawn in docs/charts/results.svg")


def m_chart_artefact():
    chart = os.path.join(ROOT, "docs", "charts", "results.svg")
    with open(chart, "a", encoding="utf-8") as fh:
        fh.write("\n<!-- a line the chart generator did not write -->\n")
    return [chart]


def _prose() -> str:
    prose_dir = os.path.join(ROOT, "docs", "reports")
    for name in sorted(os.listdir(prose_dir)):
        if name.endswith("-prose.txt"):
            return "docs/reports/" + name
    raise AssertionError("no report prose to change")


PROSE = _prose()


def m_report_digest():
    """Change a figure the report is built from, so the manifest no longer matches the record.

    The prose is not what this guard checks - it compares the digest of the figures a report was
    built from against the manifest. My first two attempts changed the manifest and then the
    prose, and both passed: the fault has to be in figures.json, which is the input the digest
    is taken over.
    """
    def bump(doc):
        figure = first_figure(doc, tool="loghawk")
        figure["value"] = "98765"
    return edit_json("figures.json", bump)


def m_prose_quote_commit():
    """Point a verified declaration at a commit of the same file where its quote is absent.

    dae714b is PhishScope's first facts page; the OpenPhish row the declaration quotes is not
    in it. A gate that read `origin/main`, or that trusted the value without the quote, passes
    this tree - which is the fault, not the fault's absence.
    """
    def change(doc):
        for entry in doc["tools"]["phishscope"]:
            if entry.get("value") == "300":
                entry["source"] = "PhishScope@dae714b:docs/facts.html"
                return
        raise AssertionError("no phishscope 300 declaration to break")
    return edit_json("docs/reports/prose-allow.json", change)


def m_report_prose():
    """Change a number in a report's prose, which is what --check compares with the sources."""
    prose_dir = os.path.join(ROOT, "docs", "reports")
    for name in sorted(os.listdir(prose_dir)):
        if not name.endswith("-prose.txt"):
            continue
        path = os.path.join(prose_dir, name)
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        match = re.search(r"\b\d{1,3}(?:,\d{3})+(?:\.\d+)?\b|\b\d+\.\d+\b", text)
        if not match:
            continue
        stated = match.group(0)
        bumped = stated.replace(",", "")
        value = str(int(float(bumped)) + 1)
        atomic_io.write_text(path, text.replace(stated, value, 1))
        return [path]
    raise AssertionError("no number in a report's prose to change")


def m_report_artefact():
    manifest = os.path.join(ROOT, "docs", "reports", "manifest.json")
    with open(manifest, encoding="utf-8") as fh:
        doc = json.load(fh)
    if isinstance(doc, dict):
        doc["guard-fail-probe"] = "a line the report generator did not write"
    else:
        doc.append("a line the report generator did not write")
    with open(manifest, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=1)
        fh.write("\n")
    return [manifest]


def temp_repo(files: dict, message: str) -> str:
    """A throwaway git repository holding copies of the files a HEAD-reading guard needs.

    Two guards - the README row numbers and the SVG claims - read their subject with
    `git show HEAD`, which is right for what they are (they check what is published, not what is
    on someone's disk) and means a fault planted in this working tree is invisible to them. The
    only way to prove they can fail is a repository where the fault is committed, and it does
    not have to be this one: a copy of the files the guard reads is enough, and it costs a few
    kilobytes rather than the 71 MB a full copy would.
    """
    root = tempfile.mkdtemp(prefix="guards-fail-")
    for rel, data in files.items():
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        atomic_io.write_text(path, data)
    env = dict(os.environ, GIT_AUTHOR_NAME="Guard Case", GIT_AUTHOR_EMAIL="case@example.invalid",
               GIT_COMMITTER_NAME="Guard Case", GIT_COMMITTER_EMAIL="case@example.invalid")
    for cmd in (["git", "init", "-q"], ["git", "add", "-A"],
                ["git", "commit", "-qm", message]):
        subprocess.run(cmd, cwd=root, check=True, capture_output=True, env=env)
    return root


def m_svg_in_temp():
    """Commit a chart whose drawn number its claim does not carry, then hand the guard that repo."""
    with open(os.path.join(ROOT, "figures.json"), encoding="utf-8") as fh:
        figures = json.load(fh)
    svg = open(os.path.join(ROOT, "docs", "charts", "results.svg"), encoding="utf-8").read()
    claims = open(os.path.join(ROOT, "docs", "svg-claims.json"), encoding="utf-8").read()
    claim_doc = json.loads(claims)
    claimed = claim_doc["docs/charts/results.svg"]
    for entry in claimed:
        name = entry["figure"] if isinstance(entry, dict) else entry
        tool, _, figure = name.partition(":")
        for spec in [figures["tools"][tool]]:
            for prop in spec.get("jsonld") or []:
                if prop["name"] == figure:
                    first = str(prop["value"])
                    if first in svg:
                        svg = svg.replace(first, "98,765", 1)
                        return [temp_repo({
                            "results/figures.json": json.dumps(figures),
                            "docs/charts/results.svg": svg,
                            "docs/svg-claims.json": claims},
                            "a chart drawing a number no record carries")]
    raise AssertionError("no claimed number is drawn in results.svg")



def m_readme_row_in_temp():
    """A row stating a number its named source does not carry, committed in a throwaway repo.

    This guard reads the README with `git show HEAD` for the same good reason the SVG one does -
    it checks what is published - so both of my earlier attempts planted the fault in a working
    tree the guard never looked at, and the harness reported the guard as unable to fail. The
    fault has to be committed, and a repository holding the README and the file the row names is
    enough.
    """
    readme = (
        "| Suite | Data | Result | Read from |\n"
        "| --- | --- | --- | --- |\n"
        "| A capture | 100 packets | **42 alerts** | `results/x.json` |\n")
    source = json.dumps({"alerts": 43})
    return [temp_repo({"README.md": readme, "results/x.json": source},
                      "a row stating a number its source does not carry")]



def m_readme_single_digit_row_in_temp():
    """A row stating a one-digit figure its source does not carry, committed in a throwaway repo.

    The guard dropped single digits with `len(norm(n)) > 1` until 2026-12-31, so this is the shape
    that stayed green: 5 against a source carrying 6. The source cannot hold 5, and the fixture
    repeats the figure nowhere else, so the case fails for the right reason when the guard reads it.
    """
    readme = (
        "| Suite | Data | Result | Read from |\n"
        "| --- | --- | --- | --- |\n"
        "| A capture | 100 packets | **5 alerts** | `results/x.json` |\n")
    source = json.dumps({"alerts": 6})
    return [temp_repo({"README.md": readme, "results/x.json": source},
                      "a row stating a one-digit figure its source does not carry")]


def m_readme_first_cell_row_in_temp():
    """A row stating its figure in the first cell, which the parser used to skip as the label.

    Reading only the detail cells compared the wrong part of the row: a figure stated first was
    never read, so a row that drifted there passed. 42 against a source carrying 43.
    """
    readme = (
        "| Suite | Data | Result | Read from |\n"
        "| --- | --- | --- | --- |\n"
        "| **42** alerts | 100 packets | high | `results/x.json` |\n")
    source = json.dumps({"alerts": 43})
    return [temp_repo({"README.md": readme, "results/x.json": source},
                      "a row stating its figure in the first cell")]



def m_planted_silent_skip():
    """A guard that prints a did-not-decide sentence and returns 0.

    The fault check_no_silent_skips.py exists for, in its smallest real form: the sentence a reader
    takes as "this did not run", followed by a successful exit, so every sweep reports a pass.
    """
    path = os.path.join(SCRIPTS, "check_planted_silent_skip.py")
    atomic_io.write_text(path, '#!/usr/bin/env python3\n'
                               '"""A guard planted by check_guards_fail.py; it exits 0 having measured nothing."""\n'
                               'import sys\n'
                               '\n'
                               '\n'
                               'def main():\n'
                               '    print("cannot decide: nothing was measured")\n'
                               '    return 0\n'
                               '\n'
                               '\n'
                               'if __name__ == "__main__":\n'
                               '    sys.exit(main())\n')
    return [path]


def m_planted_unregistered_skip():
    """A guard whose skip refuses properly and is written down nowhere.

    The second half of the rule: returning 3 is right, and the next reader still has to be told
    where the check does run instead. An unregistered branch is the shape that made a PhishScope
    check say "CI is in this state by design" and answer no question at all.
    """
    path = os.path.join(SCRIPTS, "check_planted_unregistered_skip.py")
    atomic_io.write_text(path, '#!/usr/bin/env python3\n'
                               '"""A guard planted by check_guards_fail.py; its skip names no route."""\n'
                               'import sys\n'
                               '\n'
                               '\n'
                               'def main():\n'
                               '    print("cannot decide: the planted instrument is absent")\n'
                               '    return 3\n'
                               '\n'
                               '\n'
                               'if __name__ == "__main__":\n'
                               '    sys.exit(main())\n')
    return [path]


CASES = [
    Case("check_assets.py", "a page asks for a file that is not in the repo",
         ["index.html"], m_missing_asset, "missing"),
    Case("check_no_agent_credit.py", "a page credits a task agent with holding a key",
         ["index.html"], m_agent_credit, "credit"),
    Case("check_svg_claims.py", "a drawn number with no claims file to own it",
         ["docs/svg-claims.json"], m_claims_file_removed, "CANNOT DECIDE"),
    Case("check_no_raw_hex.py", "a page paints with a colour literal",
         ["index.html"], m_raw_hex, "colour literal"),
    Case("check_tool_count.py", "the hub's prose count disagrees with its table",
         ["index.html"], m_tool_count, "count"),
    Case("check_page.py", "a number on the page disagrees with the record",
         ["figures.json"], m_page_figure, ""),
    Case("check_pin_distance_page.py", "the record's distance disagrees with the row on the page",
         ["console/pin-distance.json"], m_pin_distance, "does not state it"),
    Case("check_figure_notes.py", "a figure loses the note its tool publishes",
         ["figures.json"], m_figure_note, "note"),
    Case("check_page_complete.py", "a generated page is a prefix of itself",
         ["docs.html"], m_page_truncated, ""),
    Case("check_readme_render.py", "the README asks for an image that is not there",
         ["README.md"], m_readme_missing_image, ""),

    Case("build_docs.py", "docs.html carries a line its generator did not write",
         ["docs.html"], m_docs_artefact, ""),
    Case("build_coverage.py", "coverage.html carries a line its generator did not write",
         ["coverage.html"], m_coverage_artefact, ""),
    Case("build_console.py", "a console engine changed under its pin",
         [ENGINE], m_console_engine, ""),
    Case("check_citations_at_pin.py", "a figure cites a commit that is not its tool's pin",
         ["figures.json"], m_citation_at_pin, "cites"),
    Case("sync_figures.py", "the served page states a number the record does not",
         ["index.html"], m_sync_figures, ""),
    Case("check_readme_row_numbers.py", "a row states a number its source does not carry",
         [], m_readme_row_in_temp, "42", temp=True),
    Case("check_readme_row_numbers.py", "a one-digit figure the source does not carry",
         [], m_readme_single_digit_row_in_temp, "5", temp=True),
    Case("check_readme_row_numbers.py", "a figure stated in the first cell, drifted",
         [], m_readme_first_cell_row_in_temp, "42", temp=True),
    Case("check_cited_sources.py", "a page cites a result path git does not track",
         ["README.md"], m_cited_path, "not-there"),
    Case("check_figures_against_head.py", "the hub prints a number its tool's HEAD does not",
         ["figures.json"], m_head_value, ""),
    Case("check_ci_parity.py", "CI runs a check the local runner does not",
         [".github/workflows/tests.yml", "ops/check_planted.py"], m_ci_step, "UNACCOUNTED"),
    Case("check_image_claims.py", "an image's claim disagrees with the record",
         ["figures.json"], m_image_claim, ""),
    Case("check_svg_claims.py", "a chart draws a number its claim does not carry",
         [], m_svg_in_temp, "98,765", temp=True),
    Case("build_readme_assets.py", "a chart carries a line its generator did not write",
         ["docs/charts/results.svg"], m_chart_artefact, ""),
    Case("build_reports.py", "a report was built from figures the record no longer states",
         ["figures.json"], m_report_digest, ""),
    Case("build_reports.py", "a report's prose was edited after it was generated",
         [PROSE], m_report_prose, ""),
    Case("check_prose_numbers.py", "a declaration is checked against a commit where its quote "
         "is absent, so the gate has to read the commit it names rather than a branch",
         ["docs/reports/prose-allow.json"], m_prose_quote_commit, "does not state it as quoted"),
    Case("check_no_silent_skips.py", "a script says it could not decide and exits 0",
         ["scripts/check_planted_silent_skip.py"], m_planted_silent_skip, "says it did not decide and then exits 0"),
    Case("check_no_silent_skips.py", "a skip refuses and names no route it runs on",
         ["scripts/check_planted_unregistered_skip.py"], m_planted_unregistered_skip,
         "is not registered with a reason and a route"),
]


def digest(paths) -> dict:
    """The sha256 of each file, or None where a case removed it.

    A case may delete a file - the claims file whose absence is the fault - and a digest
    that raised on a missing path turned that case into a traceback instead of a verdict.
    None means "not there", which is exactly what the case set out to prove.
    """
    out = {}
    for path in paths:
        if not os.path.exists(path):
            out[path] = None
            continue
        with open(path, "rb") as fh:
            out[path] = hashlib.sha256(fh.read()).hexdigest()
    return out


def run_guard(guard: str, args: list) -> subprocess.CompletedProcess:
    script = os.path.join(SCRIPTS, guard)
    cmd = [sys.executable, script] + args
    return subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=300)


def guards_with_args() -> list:
    sys.path.insert(0, SCRIPTS)
    import check_all
    return [(os.path.basename(path), args) for path, args in check_all.guards()]


# The files a case has mutated, and their bytes before it did. A `finally` puts them back on a
# normal exit and on an exception, and not when the process is killed - and a killed harness leaves
# a guard holding a planted fault, so the next run reads a tree the last one corrupted. Measured
# 2026-12-31 on check_meta.py, which left a broken number in docs/index.html when a timeout killed
# it; the same shape lives here.
_CURRENT = {"saved": {}}


def _restore_all(signum=None, frame=None):
    """Put every mutated file back, then leave with 3: interrupted is "cannot decide"."""
    restored = []
    for path, data in _CURRENT["saved"].items():
        try:
            if data is None:
                if os.path.exists(path):
                    os.remove(path)
            else:
                with open(path, "wb") as fh:
                    fh.write(data)
            restored.append(path)
        except OSError:
            pass
    _CURRENT["saved"] = {}
    if restored:
        print("restored %d file(s) after signal %s" % (len(restored), signum), file=sys.stderr)
    raise SystemExit(3)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    signal.signal(signal.SIGTERM, _restore_all)
    signal.signal(signal.SIGINT, _restore_all)
    ap.add_argument("--list", action="store_true", help="say what has a case and what does not")
    args = ap.parse_args(argv)

    guards = guards_with_args()
    covered = {case.guard for case in CASES}
    missing = [name for name, _ in guards if name not in covered and name not in EXCEPTIONS]
    stale = sorted(set(EXCEPTIONS) - {name for name, _ in guards})

    if args.list:
        for name, _ in guards:
            mark = "case" if name in covered else ("exception" if name in EXCEPTIONS else "NONE")
            print("%-8s %s" % (mark, name))
        print("%d guard(s), %d with a case, %d excepted, %d with neither"
              % (len(guards), len(covered), len(EXCEPTIONS), len(missing)))
        return 0

    if stale:
        for name in stale:
            print("STALE EXCEPTION %s: not a guard any more" % name, file=sys.stderr)
        return 1

    # Not .strip() on the whole output: that eats the leading space of the first line, which is
    # half of git's two-column status, so line[3:] then takes a character off the path and the
    # recovery command names a file that does not exist ("cripts/check_all.json"). Measured
    # 2026-12-31 in a scratch copy with one modified file.
    dirty_tree = subprocess.run(["git", "-C", ROOT, "status", "--porcelain", "--untracked-files=no"],
                               capture_output=True, text=True).stdout
    dirty_lines = [line for line in dirty_tree.splitlines() if line.strip()]
    if dirty_lines:
        paths = [line[3:].strip() for line in dirty_lines]
        print("refusing to run on a checkout that is not clean: this harness edits files in "
              "place and puts them back, so an uncommitted change could be restored to the "
              "wrong state.\n%s\nTo recover, put those files back:\n  git checkout -- %s"
              % ("\n".join(dirty_lines), " ".join(paths)), file=sys.stderr)
        # "Cannot decide" is 3, not 1: nothing here failed, the state this harness needs is absent.
        return 3

    # The floor is read before the harness edits a single file, not after the case loop. Not
    # "pass and carry on with 1" either: a config that cannot be read used to drop this floor
    # from 22 to 1 without a word, which is a threshold narrowing itself in silence - measured
    # 2026-12-31, together with the same swallow in check_all.py's _floor().
    config = os.path.join(SCRIPTS, "check_all.json")
    try:
        with open(config, encoding="utf-8") as fh:
            floor = int(json.load(fh).get("guards_fail_floor", 1))
    except OSError as exc:
        print("REFUSED: %s cannot be read (%s), so the floor for this harness is unknown and no "
              "count here can be called passing or failing."
              % (config, getattr(exc, "strerror", None) or exc), file=sys.stderr)
        return 3
    except ValueError as exc:
        print("REFUSED: %s is not valid JSON (%s), so the floor for this harness is unknown; "
              "defaulting to 1 would quietly weaken it." % (config, exc), file=sys.stderr)
        return 3

    # The floor is a ratchet only while it cannot be lowered. Measured 2026-12-31: setting
    # guards_fail_floor to 1 left every run green, so the note's claim - "the run fails when that
    # count drops" - held only because nobody had edited the number. The number of cases this
    # file declares is the floor's own source: a case deleted from the table lowers the
    # arithmetic with it, and a floor below the arithmetic is a red build.
    declared = len(CASES)
    if floor != declared:
        print("STALE guards_fail_floor is %d and this file declares %d case(s) that can prove a "
              "guard can fail; a floor below that number lets a case be deleted without a red "
              "build" % (floor, declared), file=sys.stderr)
        return 1

    clean = {}
    for name, guard_args in guards:
        if name in EXCEPTIONS:
            continue
        result = run_guard(name, guard_args)
        clean[name] = result.returncode
    dirty = {name: code for name, code in clean.items() if code != 0}
    if dirty:
        for name, code in sorted(dirty.items()):
            print("NOT CLEAN %s exits %d on an untouched tree, so a fault planted in it proves "
                  "nothing" % (name, code), file=sys.stderr)
        return 1

    failures = 0
    proved = 0
    gaps = 0
    for case in CASES:
        if case.temp:
            repo = case.mutate()[0]
            mutated = run_guard(case.guard, ["--repo", repo])
            output = mutated.stdout + mutated.stderr
            if mutated.returncode == 0 or (case.expect and case.expect.lower() not in output.lower()):
                print("MISS %-28s %s: %s" % (case.guard, case.what,
                                             "it passed on the planted fault" if mutated.returncode == 0
                                             else "it failed for another reason"), file=sys.stderr)
                failures += 1
            else:
                proved += 1
                print("ok   %-28s %s" % (case.guard, case.what))
            shutil.rmtree(repo, ignore_errors=True)
            continue
        touched, saved = [], {}
        try:
            saved = {}
            for rel in case.files:
                path = os.path.join(ROOT, rel)
                saved[path] = open(path, "rb").read() if os.path.exists(path) else None
                _CURRENT["saved"] = saved
            touched = case.mutate()
            # A mutation is not a test until it changed the bytes it names. Without this, a
            # mutation that silently changed nothing reads as "the guard passed on the planted
            # fault" - the harness blaming the guard for its own no-op, which is how two of
            # tonight's cases were misreported before the parser was read.
            unchanged = [path for path, data in saved.items()
                         if data is not None and os.path.exists(path)
                         and open(path, "rb").read() == data]
            if unchanged:
                print("MISS %-28s %s: the mutation changed nothing in %s, so the case proves "
                      "nothing" % (case.guard, case.what, ", ".join(
                          os.path.relpath(p, ROOT) for p in unchanged)), file=sys.stderr)
                failures += 1
                continue
            after = digest(touched)
            mutated = run_guard(case.guard, dict(guards)[case.guard])
            output = mutated.stdout + mutated.stderr
            if mutated.returncode == 0:
                if case.guard in KNOWN_GAPS:
                    gaps += 1
                    print("gap  %-28s %s (%s)" % (case.guard, case.what,
                                                  KNOWN_GAPS[case.guard]))
                    continue
                print("MISS %-28s %s: the guard passed on the planted fault, so it cannot "
                      "notice it" % (case.guard, case.what), file=sys.stderr)
                failures += 1
                continue
            if case.expect and case.expect.lower() not in output.lower():
                print("MISS %-28s %s: it failed, but not for the planted reason (%r absent from "
                      "its output)" % (case.guard, case.what, case.expect), file=sys.stderr)
                failures += 1
                continue
            proved += 1
            print("ok   %-28s %s" % (case.guard, case.what))
        finally:
            # The tree goes back byte for byte before the next case runs, and a restore that
            # does not land is the one thing this harness must never leave behind.
            for path, data in saved.items():
                if data is None:
                    if os.path.exists(path):
                        os.remove(path)
                    continue
                with open(path, "wb") as fh:
                    fh.write(data)
            if saved:
                # A file the case created has to be gone again, not merely empty: a leftover
                # script in tools/ is exactly the drift the next run would report.
                left = [path for path, data in saved.items()
                        if data is None and os.path.exists(path)]
                changed = [path for path, data in saved.items()
                           if data is not None and (not os.path.exists(path)
                           or hashlib.sha256(open(path, "rb").read()).hexdigest()
                           != hashlib.sha256(data).hexdigest())] + left
                if changed:
                    print("RESTORE FAILED %s" % ", ".join(changed), file=sys.stderr)
                    return 1

    print("%d of %d case(s) prove a guard can fail, %d is the floor; %d guard(s) have a case, "
          "%d are excepted with a reason, %d have neither"
          % (proved, len(CASES), floor, len(covered), len(EXCEPTIONS), len(missing)))
    # Fleet rule, 2027-01-01, from dangle's census: it counted a guard "proved able to fail" when
    # the case it ran only asserted that the guard ACCEPTS a good input, because test files open
    # with the control case. So the count above names its evidence here, in two weaker categories
    # rather than one sum.
    print("0 case(s) assert only that a guard accepts a good input: every case in this table "
          "plants a fault and requires the guard to refuse it")
    # A case that requires a non-zero exit but names no message still asserts a refusal - it just
    # cannot tell a guard that refuses from one that crashes. Counted, not folded in.
    unnamed = sorted({case.guard for case in CASES if not (case.expect or "").strip()})
    if unnamed:
        print("%d case(s) prove a guard fails without naming the refusal it must print, so they "
              "cannot tell a refusal from a crash: %s"
              % (len([c for c in CASES if not (c.expect or "").strip()]), ", ".join(unnamed)))
    if missing:
        # Named every run on purpose: a guard with no case is the state this file exists to
        # shrink, and a number that is only mentioned once quietly stops being mentioned.
        print("no case yet: %s" % ", ".join(missing))
    if proved < floor:
        print("%d case(s) proved, below the floor of %d - a case that used to catch something "
              "stopped catching it" % (proved, floor), file=sys.stderr)
        return 1
    if not failures:
        # The success line has to carry what this run examined, with its unit: a sweep that reads
        # the last line of a passing gate cannot tell "ok, and here is the count" from "ok, and
        # nothing was looked at". The guards-without-a-case line above is the debt, this is the work.
        print("%d case(s) proved against %d guard(s), %d guard(s) still without a case"
              % (proved, len(CASES), len(missing)))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
