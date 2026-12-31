#!/usr/bin/env python3
"""Ask whether a pinned figure still describes the code at HEAD.

Every row on the hub says "pinned <sha>", which is honest about where the number came
from and is only half of what a reader needs. If the file the figure was read out of
has changed since the pin, the number may no longer describe the tool, and nothing on
the hub says so. This check answers that question for each tool.

    python3 scripts/check_pins.py --repos-dir ..            # read the clones as they are
    python3 scripts/check_pins.py --repos-dir .. --fetch    # fetch origin first

Drift is not the same as staleness. A repository can be fifty commits ahead of a pin
while the pinned file is byte-identical, and then the figure still describes the code.
A changed file is not staleness either: an owner can edit prose and move the file
without moving a number. So the failing condition is narrow - the row is stale when the
pinned file is gone at HEAD, or when a value the row shows is no longer in the copy at
HEAD. Exit 0 when nothing is stale, 1 when something is, 2 when nothing could be looked
at, because "cannot look" must never read as "looked and found nothing".
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIGURES = ROOT / "figures.json"
PROVEN = ROOT / "console" / "PROVEN.json"
MANIFEST = ROOT / "console" / "engines" / "manifest.json"


def git(local: str, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", local, *args], capture_output=True, text=True)


def head_of(local: str) -> str | None:
    """The branch the row's pin should be compared against."""
    for ref in ("refs/remotes/origin/main", "refs/remotes/origin/master", "HEAD"):
        out = git(local, "rev-parse", "--verify", "--quiet", ref + "^{commit}")
        if out.returncode == 0 and out.stdout.strip():
            return out.stdout.strip()
    return None


def walk_json(text: str, path: str):
    """The value at a dotted path in a JSON document, or a marker when it is not there.

    A missing key returns a string, never None: a document that no longer has the field
    and one that holds a null must not read the same, because the first is the file
    moving under the pin and the second is a value.
    """
    try:
        node = json.loads(text)
    except ValueError:
        return "<not JSON>"
    for part in path.split("."):
        if isinstance(node, dict) and part in node:
            node = node[part]
        elif isinstance(node, list) and part.isdigit() and int(part) < len(node):
            node = node[int(part)]
        else:
            return "<absent>"
    return node


PROBE_FORMS = ("equals", "has", "at_least")

KINDS = {
    "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "string": lambda v: isinstance(v, str),
    "list": lambda v: isinstance(v, list),
    "object": lambda v: isinstance(v, dict),
}


def probe_problem(probe: dict, text: str) -> str | None:
    """One probe's verdict against the file at HEAD, or None when it holds.

    A probe states one of three things, and which one it states is the point:
      equals    a number the tool promises - a floor, a budget, a grade, a zero.
                Equality is right here: a promise that moves without a red is the fault
                the whole pin record exists to catch.
      has       a measurement, whose value a new capture legitimately moves. The path must
                resolve and hold the kind it names, and the value is not compared.
      at_least  a monotone count, such as the size of a rubric: it may grow, and must not
                shrink.
    A probe that states none of the three, or more than one, is refused: a row that cannot
    say what it asserts is the fault this form exists to stop, and the first version of
    this file compared every measurement for equality - so a tool taking a new capture read
    as a broken pin (ioctrace, 2026-12-31: 118 was the previous capture, not this one).
    """
    forms = [form for form in PROBE_FORMS if form in probe]
    if len(forms) != 1:
        return ("%s states %s, and a probe states exactly one of equals, has, at_least"
                % (probe.get("path", "?"), " and ".join(forms) if forms else "no form"))
    got = walk_json(text, probe["path"])
    if got in ("<absent>", "<not JSON>"):
        return "%s is %s" % (probe["path"], got)
    form = forms[0]
    if form == "equals":
        if got != probe["equals"]:
            return "%s is %r, not %r" % (probe["path"], got, probe["equals"])
        return None
    kind = probe.get("kind")
    if kind not in KINDS:
        return ("%s names kind %r, and the kinds are %s"
                % (probe["path"], kind, ", ".join(sorted(KINDS))))
    if not KINDS[kind](got):
        return "%s is %r, which is not %s" % (probe["path"], got, kind)
    if form == "at_least":
        if not KINDS["number"](got):
            return "%s is %r, which cannot be compared with a floor" % (probe["path"], got)
        if got < probe["at_least"]:
            return ("%s is %r, below the floor of %r" % (probe["path"], got, probe["at_least"]))
    return None


def inspect(tool: str, spec: dict, repos_dir: str, do_fetch: bool) -> dict:
    """One row's answer: current, moved, off-branch, or cannot look."""
    src = spec["source"]
    name = src["repo"].split("/")[1]
    local = os.path.join(repos_dir, name)
    row = {"tool": tool, "repo": src["repo"], "pinned": src["commit"], "path": src["path"]}

    if not os.path.isdir(local):
        return {**row, "state": "cannot-look", "why": f"no clone at {local}"}
    if do_fetch:
        git(local, "fetch", "--quiet", "origin")
    if git(local, "cat-file", "-e", f"{src['commit']}^{{commit}}").returncode != 0:
        return {**row, "state": "cannot-look", "why": f"pinned commit {src['commit']} not in the clone"}

    head = head_of(local)
    if not head:
        return {**row, "state": "cannot-look", "why": "no HEAD to compare against"}
    row["head"] = head[:7]
    if head.startswith(src["commit"]) or src["commit"].startswith(head[:7]):
        return {**row, "state": "current"}

    on_branch = git(local, "merge-base", "--is-ancestor", src["commit"], head).returncode == 0
    behind = git(local, "rev-list", "--count", f"{src['commit']}..{head}")
    row["behind"] = int(behind.stdout.strip()) if behind.returncode == 0 and behind.stdout.strip() else None
    if not on_branch:
        return {**row, "state": "off-branch",
                "why": f"{src['commit']} is not an ancestor of {head[:7]}"}

    diff = git(local, "diff", "--quiet", src["commit"], head, "--", src["path"])
    if diff.returncode == 0:
        return {**row, "state": "current-file"}
    if diff.returncode != 1:
        return {**row, "state": "cannot-look", "why": f"git diff failed: {diff.stderr.strip()}"}

    # The file changed. That alone does not make the row wrong - an owner editing
    # prose moves the file without moving a number. The row is stale when the file
    # is gone at HEAD, or when a value the row shows is no longer in it.
    shown = git(local, "show", f"{head}:{src['path']}")
    if shown.returncode != 0:
        return {**row, "state": "stale", "why": f"{src['path']} is gone at {head[:7]}"}
    missing = [p for p in (spec.get("probe") or []) if p not in shown.stdout]
    if missing:
        return {**row, "state": "stale",
                "why": f"{src['path']} at {head[:7]} no longer shows {', '.join(map(repr, missing))}"}
    # A probe written as a JSON path, for the files whose numbers are values rather than
    # text: a substring probe on a JSON document is a check that a reformat can break, and
    # a substring like "114" matches far more than the field it was meant to watch.
    bad = []
    for probe in spec.get("probe_json") or []:
        problem = probe_problem(probe, shown.stdout)
        if problem:
            bad.append(problem)
    if bad:
        return {**row, "state": "stale",
                "why": f"{src['path']} at {head[:7]}: {'; '.join(bad)}"}
    # The row's recorded probes are a handful of values; the tool's published figures are more.
    # "Every value the row shows is still in the new copy" was true and narrower than it read: a
    # figure whose value changed in the JSON-LD while the probes stayed put was reported as
    # harmless drift. Compare the published values too, and say which ones the new copy does not
    # state - the states check will refuse the pin move, but this line must not promise more
    # than it checked.
    # A number is the same number with or without its thousands separators, and a file that
    # reformats must not read as a changed figure: compare on the digits.
    def stated(value) -> bool:
        text = str(value)
        return text in shown.stdout or text.replace(",", "") in shown.stdout.replace(",", "")

    # Only a value that is a number can be looked for in the file as text. A published value
    # written as prose - "11 of 11", "4 runs, identical" - is derived from a list of passes, and
    # searching for that phrase in the JSON would report every one of them as unstated. Those are
    # counted and named as not compared rather than guessed at, which is the difference between a
    # check that cannot decide and one that decides wrongly.
    numeric = re.compile(r"^[0-9][0-9,.]*$")
    comparable = [p for p in (spec.get("jsonld") or []) if numeric.match(str(p.get("value", "")).strip())]
    not_comparable = [p.get("name", "?") for p in (spec.get("jsonld") or []) if p not in comparable]
    unstated = [p.get("name", "?") for p in comparable if not stated(p.get("value", ""))]
    probes = len(spec.get("probe") or []) + len(spec.get("probe_json") or [])
    if unstated:
        return {**row, "state": "moved-values", "probes": probes, "unstated": unstated,
                "not_compared": not_comparable}
    if not probes:
        # Saying "every shown value is still in it" with no recorded value would be a
        # claim the check did not make. Eight tools were in this state tonight, and two
        # of them had moved a number while the summary line implied otherwise.
        return {**row, "state": "moved-unchecked",
                "why": f"{src['path']} changed and no value is recorded to check it against"}
    return {**row, "state": "moved", "probes": probes}


def console_problems(repos_dir: str, figures: dict, proven_path: Path, manifest_path: Path) -> list:
    """Every commit a console cites must be a commit its tool's repository carries.

    The figures check above covers the pins a row shows. The console has its own two
    sets - the commit each console was proven at, and the commit each engine bundle was
    copied from - and until now nothing asked whether either one resolves. Three
    different sets of pins in this suite have cited commits no clone could fetch tonight,
    so this is the cheap version of that question for the two sets the console owns.
    """
    problems = []
    repo_of = {tool: spec["source"]["repo"] for tool, spec in figures.get("tools", {}).items()}

    def resolves(tool: str, commit: str, where: str) -> None:
        repo = repo_of.get(tool)
        if not repo:
            problems.append(f"{where}: {tool} has no repository recorded in figures.json, so its "
                            f"commit {commit} cannot be checked")
            return
        local = os.path.join(repos_dir, repo.split("/")[1])
        if not os.path.isdir(local):
            problems.append(f"{where}: no clone of {repo} at {local}, so {commit} cannot be checked")
            return
        if git(local, "cat-file", "-e", f"{commit}^{{commit}}").returncode != 0:
            problems.append(f"{where}: {repo} does not carry {commit}, so a reader cannot fetch "
                            f"what the console was proven or built from")

    proven = json.loads(Path(proven_path).read_text(encoding="utf-8")).get("consoles", {})
    for tool, entry in sorted(proven.items()):
        resolves(tool, entry["commit"], "console/PROVEN.json")

    manifest = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    for tool, entry in sorted(manifest.items()):
        resolves(tool, entry["commit"], "console/engines/manifest.json")

    # Resolving is not agreeing. PROVEN names the commit the console was driven at, the
    # manifest names the commit each bundle was copied from, and figures.json names the
    # commit the hub row cites. A pin move writes all three, so they are meant to be one
    # fact written down three times - and nothing compared them. On 2026-12-30
    # beaconhunter read aab9af3 in PROVEN while the manifest and the row read 37235a5,
    # and every check passed: the engine bytes were identical at both commits, so no
    # number was wrong, and a reader still could not tell which commit the drive
    # describes. Agreement is the cheap thing to check, so check it.
    for tool in sorted(set(proven) & set(manifest)):
        said = {"console/PROVEN.json": proven[tool].get("commit", ""),
                "console/engines/manifest.json": manifest[tool].get("commit", ""),
                "figures.json": (figures.get("tools", {}).get(tool, {})
                                 .get("source", {}).get("commit", ""))}
        # figures.json records a short sha and the two console files record the full
        # one, so compare as prefixes: the same commit written at two lengths is not a
        # disagreement, and aab9af3 against 37235a5 still is.
        cited = [commit for commit in said.values() if commit]
        agrees = all(a.startswith(b) or b.startswith(a) for a in cited[1:] for b in cited[:1])
        if not agrees:
            detail = ", ".join(f"{where} says {commit[:8] or '(none)'}"
                               for where, commit in said.items())
            problems.append(f"{tool}: one console pin, recorded three times, disagrees - {detail}. "
                            f"Move the pin again so all three are written together rather than "
                            f"editing one of them")
    return problems


# Every figure may be cited at a commit behind its row's pin, but the count can only go down.
# Nine tools reached 2026-12-30 with every figure behind and no check noticed, because the
# values were still true and nothing asked whether the pin's copy stated them. The ratchet is
# what keeps that from happening again: a drive re-sources the citations (move_pin does it), so
# the honest ceiling is zero and a move that forgets fails here instead of nine drives later.
MAX_BEHIND = 0

NUMBER = re.compile(r"[0-9][0-9,]*(?:\.[0-9]+)?")


def numbers(text: str) -> set:
    return {match.replace(",", "") for match in NUMBER.findall(text or "")}


def absent(value, text) -> list:
    """The numbers in a published value that the file does not state."""
    present = numbers(text or "")
    return sorted(token for token in numbers(str(value)) if token not in present)


def figure_problems(repos_dir: str, figures: dict):
    """Every published value, checked against its own citation and against the pin's copy.

    Three different faults, kept apart because they are fixed differently:
      WRONG    the file the value cites does not state it - the citation is wrong or the
               number was typed from somewhere else.
      STALE    the file the value cites states it at the cited commit, and the same file at
               the row's pin does not - the engine was re-measured and the row kept the old run.
      BEHIND   the value is true at its citation and at the pin, and the citation is an older
               commit than the pin - a true number the pin does not itself cover.
    """
    wrong, stale, behind, unreadable = [], [], [], []
    cache = {}

    def read(repo: str, commit: str, path: str):
        key = (repo, commit, path)
        if key not in cache:
            local = os.path.join(repos_dir, repo.split("/")[-1])
            if not os.path.isdir(local):
                cache[key] = "no clone"
            else:
                cache[key] = git(local, "show", "%s:%s" % (commit, path)).stdout
        return cache[key]

    for tool, spec in sorted(figures.get("tools", {}).items()):
        pin = (spec.get("source") or {}).get("commit", "")
        for entry in spec.get("jsonld", []):
            value = entry.get("value", "")
            for source in entry.get("sources", []):
                path, commit = source.get("path", ""), source.get("commit", "")
                at_cited = read(source.get("repo", ""), commit, path)
                if at_cited == "no clone":
                    unreadable.append("%s: no clone of %s, so %s cannot be checked"
                                      % (tool, source.get("repo", ""), path))
                    continue
                missing = absent(value, at_cited)
                if missing:
                    wrong.append("%s: %s = %s, and %s at %s does not state %s"
                                 % (tool, entry.get("name", ""), value, path, commit[:8],
                                    ", ".join(missing)))
                    continue
                if commit != pin:
                    at_pin = read(source.get("repo", ""), pin, path)
                    missing_at_pin = absent(value, at_pin)
                    if missing_at_pin:
                        stale.append("%s: %s = %s; %s states it at %s and the pin %s does not "
                                     "state %s" % (tool, entry.get("name", ""), value, path,
                                                   commit[:8], pin[:8], ", ".join(missing_at_pin)))
                        continue
                    behind.append("%s: %s = %s is cited at %s, behind the pin %s; the pin's copy "
                                  "still states it" % (tool, entry.get("name", ""), value,
                                                       commit[:8], pin[:8]))
    return wrong, stale, behind, unreadable


def withdrawn(proven: dict) -> dict:
    """Console records withdrawn because their evidence names a commit nobody can fetch.

    On 2026-12-29 two entries named engine commits that were not prefixes of any
    commit in their repositories, so the record claimed a drive against an engine a
    reader could not fetch. A withdrawn entry is not a pass and not a failure: it is
    printed with its reason, and it is restored by driving the console again rather
    than by editing the hash.
    """
    return proven.get("withdrawn_consoles") or {}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--repos-dir", default=str(ROOT.parent),
                    help="directory holding one clone per tool (default: the hub's parent)")
    ap.add_argument("--fetch", action="store_true", help="git fetch origin before comparing")
    ap.add_argument("--figures", default=str(FIGURES),
                    help="figures.json to read the pins out of (default: the hub's own)")
    ap.add_argument("--proven", default=str(PROVEN), help="console/PROVEN.json to check")
    ap.add_argument("--manifest", default=str(MANIFEST),
                    help="console/engines/manifest.json to check")
    ap.add_argument("--json", action="store_true", help="machine-readable rows")
    args = ap.parse_args(argv)

    figures_doc = json.loads(Path(args.figures).read_text(encoding="utf-8"))
    tools = figures_doc["tools"]
    tools_all = figures_doc
    rows = [inspect(tool, spec, args.repos_dir, args.fetch) for tool, spec in tools.items()]

    console = console_problems(args.repos_dir, tools_all, Path(args.proven), Path(args.manifest))
    # Not `behind`: the per-tool print loop below uses that name for a distance string,
    # and shadowing it turned the list into characters that read as one figure each.
    wrong_figs, stale_figs, behind_figs, unreadable = figure_problems(args.repos_dir, tools_all)
    proven_doc = json.loads(Path(args.proven).read_text(encoding="utf-8"))
    for tool, entry in sorted(withdrawn(proven_doc).items()):
        print("WITHDRAWN console/%s: %s" % (tool, entry.get("reason", "no reason recorded")))
    moved = [r for r in rows if r["state"] == "moved"]
    moved_values = [r for r in rows if r["state"] == "moved-values"]
    stale = [r for r in rows if r["state"] == "stale"]
    unchecked = [r for r in rows if r["state"] == "moved-unchecked"]
    off = [r for r in rows if r["state"] == "off-branch"]
    blind = [r for r in rows if r["state"] == "cannot-look"]
    looked = len(rows) - len(blind)

    if args.json:
        print(json.dumps({"rows": rows, "stale": len(stale), "moved": len(moved),
                          "moved_unchecked": len(unchecked), "off_branch": len(off),
                          "cannot_look": len(blind), "looked": looked}, indent=1))
    else:
        width = max(len(r["tool"]) for r in rows)
        for r in rows:
            behind = "" if r.get("behind") is None else f"{r['behind']} behind"
            note = {"current": "at HEAD",
                    "current-file": f"{behind}, source file unchanged",
                    "moved": f"{behind}, file moved, {r.get('probes', 0)} recorded value(s) still in it",
                    "moved-values": f"{behind}, file moved, {len(r.get('unstated') or [])} published figure(s) no longer stated",
                    "moved-unchecked": f"{behind}, file moved, NO VALUE RECORDED to check",
                    "stale": f"{behind}, STALE: {r.get('why', '')}",
                    "off-branch": r.get("why", "off branch"),
                    "cannot-look": r.get("why", "")}[r["state"]]
            print(f"{r['tool']:<{width}}  {r['pinned']}  {r.get('head', '?'):<8}  {note}")
        print()
        print(f"{looked} of {len(rows)} tools looked at; {len(stale)} stale, {len(moved)} file(s) "
              f"moved with the recorded values still in them, {len(moved_values)} moved with a "
              f"published figure no longer stated, {len(unchecked)} moved with no value "
              f"recorded to check, {len(off)} pin(s) off the branch, {len(blind)} could not be "
              f"looked at; {len(console)} console pin problem(s)")
        print(f"published values: {len(wrong_figs)} wrong, {len(stale_figs)} stale against their "
              f"pin, {len(behind_figs)} cited behind their pin (ceiling {MAX_BEHIND}), "
              f"{len(unreadable)} could not be read")

    for problem in console:
        print(f"CONSOLE {problem}", file=sys.stderr)
    for problem in wrong_figs:
        print(f"FIGWRONG {problem}. Correct the value or the citation; a reader is being shown a "
              f"number its own source does not carry.", file=sys.stderr)
    for problem in stale_figs:
        print(f"FIGSTALE {problem}. Re-measure from the pinned copy; do not hand-type the new "
              f"number.", file=sys.stderr)
    for problem in behind_figs:
        print(f"FIGBEHIND {problem}. Re-source the citation with a pin move.", file=sys.stderr)
    for problem in unreadable:
        print(f"FIGBLIND {problem}.", file=sys.stderr)
    if len(behind_figs) > MAX_BEHIND:
        print(f"FIGRATCHET {len(behind_figs)} figure(s) cite a commit behind their pin, and the "
              f"ceiling is {MAX_BEHIND}: the count may only go down, so a move that re-sources "
              f"nothing is refused here.", file=sys.stderr)
    for r in stale:
        print(f"STALE   {r['repo']}: {r['why']}; the row's figure came from the pinned copy, so "
              f"only a pin move clears this. If the pin is being held on purpose, record it in "
              f"PIN_HOLD with the commit it was made against - this row stays stale until the "
              f"pin moves, and that is the point of it.", file=sys.stderr)
    for r in moved_values:
        prose = r.get("not_compared") or []
        tail = (" %d prose value(s) were not compared: %s." % (len(prose), ", ".join(prose))
                if prose else "")
        print(f"VALUES  {r['repo']}: {r['path']} changed between {r['pinned']} and {r['head']}, and "
              f"the new copy no longer states: {', '.join(r.get('unstated') or [])}. Re-pin and "
              f"regenerate those figures from the file; do not hand-type the new numbers.{tail}",
              file=sys.stderr)
    for r in unchecked:
        print(f"UNCHECKED {r['repo']}: {r['why']}. Record a probe value for this row or it cannot "
              f"be checked at HEAD.", file=sys.stderr)
    for r in moved:
        print(f"MOVED   {r['repo']}: {r['path']} changed between {r['pinned']} and {r['head']}, "
              f"and all {r.get('probes', 0)} value(s) recorded for this row are still in the new "
              f"copy - drift to re-pin, not a wrong number.", file=sys.stderr)
    for r in off:
        print(f"OFF     {r['repo']}: {r['why']}; a clone cannot reach the pin from the branch, "
              f"so the row cites a commit main does not carry.", file=sys.stderr)
    for r in blind:
        print(f"BLIND   {r['tool']}: {r['why']}", file=sys.stderr)

    if stale or off or console or wrong_figs or stale_figs or unreadable or len(behind_figs) > MAX_BEHIND:
        return 1
    if not looked:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
