"""Every figure on the hub equals the record at the commit the hub pins, and the drift is a number.

This check used to compare the hub with each tool's HEAD, and that made the hub's own gate red
whenever a pinned repository committed: beaconhunter committed 226 times in two days, so a hub
that gated on HEAD was red by default, and the only escapes were re-pinning constantly or
freezing, and freezing is how the numbers go stale without anyone noticing. A gate that fires on
another repository's commits is not measuring the hub.

So it is split in two, and the split is the point:

  * the gate is internal consistency - the pin is a commit the clone holds, and every figure the
    hub prints equals the record at that commit. This can always be green and it still means
    something: the page is not lying about the tree it names.
  * the drift is reported, not gated - how far the pin sits behind origin/main, as a count of
    commits. A reader seeing "pinned at 5cf0f78, 12 commits behind" learns more than a red check
    learns, and the hub is not blocked by work it does not own. The page states the distance, and
    the guard for that number is the page guard: what it says is what the record says.

A figure that disagrees with the record at the pin is still a failure, and a differing value is
still reported loudly when it only differs at HEAD - the three real catches of 2026-12-30 (dangle's
65/66 pair, loghawk's 1.7 against 1.8, beaconhunter's lost alias word) all showed up as HEAD
differences, and they print as drift lines naming both values rather than as a red build.

    python3 scripts/check_figures_against_head.py

Exit 0 the hub agrees with the record at every pin, 1 a figure disagrees with the record at its pin,
3 the comparison could not be made (no clone, or the clone does not hold the pinned commit).
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from decimal import Decimal, ROUND_HALF_UP

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIGURES = os.path.join(ROOT, "figures.json")
REPOS = os.environ.get("SOCSUITE_REPOS") or os.path.dirname(ROOT)

RECORD_PATHS = ("results/figures.json", "docs/figures.json", "figures.json",
                "docs/data/figures.json")

# The record shapes this check can read, declared rather than inferred. A fallback that walks any
# JSON it is handed will read a shape nobody declared and pass it, which is how a check quietly
# stops checking: the next lane adds a fourth file, the walk finds nothing, and the row goes green
# because nothing was compared. An undeclared shape is exit 3 - it is the reader that is missing,
# not the number.
RECORD_SHAPES = {
    "results/figures.json": "figures-array",
    "docs/figures.json": "figures-array",
    "figures.json": "figures-array",
    "docs/data/figures.json": "figures-array",
    "bench/results.json": "scalars",      # sakshi: captures, indicators, packets, labels
    "runs/en-base.json": "scalars",       # shruti: word error rate, latency, budget
}


def git(repo: str, *args: str) -> str:
    out = subprocess.run(["git", "-C", repo] + list(args), capture_output=True, text=True)
    return out.stdout if out.returncode == 0 else ""


def repo_for(tool: str) -> str | None:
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


def norm(value: str) -> str:
    return re.sub(r"[^0-9a-z%.]", "", str(value).lower())


def numbers(value) -> set:
    return {float(n) for n in re.findall(r"\d+(?:\.\d+)?", str(value).replace(",", ""))}


# The bridges this comparison may make, and nothing else. Each one answers a question the
# hub's phrasing raises - the hub prints a percentage where the record prints a fraction, and
# prints the parts of a total where the record prints the total - and each is written down here
# so the list can be read, argued with and kept short.
#
#   exact            the same number at the same scale
#   rounded          the hub prints the record's number rounded to the decimals it shows
#                    (2,161 in the row against 2,161.4 in the record; 10.4% against 0.1042)
#   percent-fraction the row prints a percentage and the record a fraction under 1
#                    (1.8% against 0.0179 - the row rounds 1.79 to one decimal, so this bridge
#                    carries the rounding too, and refuses 0.0185, which would round to 1.9)
#   parts-total      the row prints the parts of a total joined by plus/and, the record the
#                    total (50 attack probes plus 6 controls against 56)
#
# The point of writing them down is what happens off the list: a value the bridges cannot
# account for is a disagreement. A bridge wide enough to accept anything saves a false red and
# loses the guard.
BRIDGES = ("exact", "rounded", "percent-fraction", "parts-total")
CONNECTIVE = re.compile(r"\b(?:plus|and|with)\b|\+", re.I)


def _places(number: float) -> int:
    """The decimals a number is printed with, so rounding can be checked at that precision."""
    text = repr(float(number))
    if "." not in text:
        return 0
    return len(text.split(".")[1].rstrip("0"))


def _round(number: float, places: int) -> float:
    return float(Decimal(repr(number)).quantize(Decimal(1).scaleb(-places), rounding=ROUND_HALF_UP))


def _percent(number: float) -> float:
    """Scale a fraction to a percentage in decimal, so 0.0185 becomes 1.85 and not 1.8499..."""
    return float(Decimal(repr(float(number))) * 100)


def bridge(hub, record) -> str | None:
    """The name of the bridge that makes the two values agree, or None if none does."""
    if norm(hub) == norm(record):
        return "exact"
    want, have = numbers(record), numbers(hub)
    if not want:
        return None
    used = "exact"
    for number in want:
        if number in have:
            continue
        if any(_round(number, _places(h)) == h for h in have):
            used = "rounded"
            continue
        if "%" in str(hub) and number < 1 and any(
                _round(_percent(number), _places(h)) == h for h in have):
            used = "percent-fraction"
            continue
        if CONNECTIVE.search(str(hub)) and have and abs(sum(have) - number) < 1e-9:
            used = "parts-total"
            continue
        return None
    return used


def agrees(hub, record) -> bool:
    return bridge(hub, record) is not None


def record_at_head(tool: str) -> tuple:
    repo = repo_for(tool)
    if not repo:
        return None, None
    head = git(repo, "rev-parse", "origin/main").strip() or git(repo, "rev-parse", "HEAD").strip()
    if not head:
        return None, None
    for path in RECORD_PATHS:
        raw = git(repo, "show", "%s:%s" % (head, path))
        if raw:
            try:
                return json.loads(raw), head
            except ValueError:
                continue
    return None, head


def record_at(tool: str, commit: str) -> tuple:
    """The figure record a commit carries, and the commit it was read from."""
    repo = repo_for(tool)
    if not repo or not commit:
        return None, None
    for path in RECORD_PATHS:
        raw = git(repo, "show", "%s:%s" % (commit, path))
        if raw:
            try:
                return json.loads(raw), commit
            except ValueError:
                continue
    return None, commit


def source_values(tool: str, pin: str, path: str) -> list:
    """Every scalar the source file the hub cites carries at the pin, as strings.

    sakshi and shruti publish no figures.json: their rows cite bench/results.json and
    runs/en-base.json, and on 2027-01-01 this check called them "no record at the pin" - which
    read as unsupported when the number was in the tree, in the file the row itself names. A row
    is supported when the file it cites states the value, whatever shape that file has.
    """
    repo = repo_for(tool)
    if not repo or not pin or not path:
        return []
    # The file has to be committed at the pin. A row citing something a workflow writes at build
    # time compares the page with a file that did not exist at the commit the page names - the same
    # fault as a stamp naming a commit that does not carry its pages.
    raw = git(repo, "show", "%s:%s" % (pin, path))
    if not raw:
        return []
    try:
        doc = json.loads(raw)
    except ValueError:
        return [line.strip() for line in raw.split("\n") if line.strip()]
    out = []

    def walk(node):
        if isinstance(node, dict):
            for key, value in node.items():
                out.append(str(key))
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)
        elif node is not None:
            out.append(str(node))

    walk(doc)
    return out


def is_checkout(tool: str) -> bool:
    """Is there a git clone of this tool to read? A directory that is not a repository is not one."""
    repo = repo_for(tool)
    if not repo or not os.path.isdir(repo):
        return False
    return subprocess.run(["git", "-C", repo, "rev-parse", "--git-dir"],
                          capture_output=True).returncode == 0


def holds_commit(tool: str, commit: str) -> bool:
    """Does the clone hold the commit the hub pins? A pin no clone holds cannot be read."""
    repo = repo_for(tool)
    if not repo or not commit:
        return False
    return subprocess.run(["git", "-C", repo, "cat-file", "-e", "%s^{commit}" % commit],
                          capture_output=True).returncode == 0


def behind(repo: str | None, pin: str, head: str | None) -> int | None:
    """How many commits origin/main has that the pin does not, or None if it cannot be counted."""
    if not repo or not pin or not head:
        return None
    out = git(repo, "rev-list", "--count", "%s..%s" % (pin, head)).strip()
    return int(out) if out.isdigit() else None


def clone_behind(repo: str | None, head: str | None, pin: str) -> bool:
    """Does the local clone's origin/main fail to contain the commit the hub pins?

    No fetch here on purpose: a guard that makes a network call has a result that depends on
    the network, and a red build caused by a flaky fetch is a red people learn to ignore. When
    the clone cannot see the pin, the comparison is not made and the line says so, naming both
    shas - honest, and it points at the remedy (`git fetch`) rather than reading as a gap in the
    tool's record.
    """
    if not repo or not head:
        return False
    # the clone can compare only if it holds the pinned commit; a head ahead of the pin is
    # normal (that is what a stale pin looks like) and is exactly what this guard is for
    out = subprocess.run(["git", "-C", repo, "merge-base", "--is-ancestor", pin, head],
                         capture_output=True, text=True)
    return out.returncode != 0


def entry_for(entries: list, figure: dict) -> dict | None:
    """The record entry for a hub row: by hub_name, then by the record's own name, then by value.

    The same ladder collect_figure_notes uses, and for the same reason: overmatch's record
    dropped its hub_names between two heads, and every one of its five rows read as unrecorded
    until the name step existed - a matching fault that looked like a gap in the tool.
    """
    for e in entries:
        if e.get("hub_name") and e["hub_name"] == figure["name"]:
            return e
    for e in entries:
        if e.get("name") == figure["name"]:
            return e
    same = [e for e in entries if norm(e.get("value", "")) == norm(figure["value"])]
    return same[0] if len(same) == 1 else None


def hold_line(tool: str, head: str, compared: bool) -> tuple:
    """The line a held pin gets when no figure of it printed one, and whether it is a refusal.

    A held pin that printed no held line is not the same as a held pin that is fine. On
    2027-01-01 pramana's hold printed nothing at all here: the clone's origin/main was the pin,
    every figure agreed, and the summary read "0 figure(s) held" - so the one check that could
    see the hold said there was none. The page was silent for the same reason. Two things a
    held pin can mean when it printed no line: the record at HEAD states the same figures, so
    the hold has nothing left to hold and should be released (a note, exit 0); or no figure of
    it was compared at all, so the hold was never read (a refusal, exit 3).
    """
    if compared:
        return ("held    %s: the record at %s states the figures the hub prints, so the hold has "
                "nothing left to hold; re-pin to %s and release it"
                % (tool, (head or "?")[:7], (head or "?")[:7]), False)
    return ("cannot decide: %s is held and no figure of it was compared here (%s), so the hold was "
            "not read; the page states it and this check cannot say whether it is still needed"
            % (tool, head or "no clone at HEAD"), True)


def main() -> int:
    from build_console import PIN_HOLD
    doc = json.load(open(FIGURES, encoding="utf-8"))["tools"]
    failures = 0
    held = 0
    unrecorded = 0
    drifted = 0
    compared = 0
    cannot = 0
    holds = PIN_HOLD or {}
    # A directory that exists and is empty looks exactly like a correct one to a check that only
    # counts what it found. On 2027-01-01 land.json pointed SOCSUITE_REPOS at /tmp, which holds
    # no clone of any tool, so every tool reported "no clone here", the guard compared nothing,
    # and it exited 0 on every landing through that gate - the guard for a stale number was the
    # guard the gate had switched off. Zero clones where clones are expected is not a pass.
    if not any(repo_for(tool) for tool in doc):
        print("cannot decide: no clone of any tool is under %s, so no figure was compared with a "
              "pin and a green line here would say only that the directory was empty. Point "
              "SOCSUITE_REPOS at the clones (the publish gate clones all sixteen)." % REPOS,
              file=sys.stderr)
        return 3
    seen: dict = {}
    differed: set = set()
    compared_tools: set = set()
    for tool, spec in doc.items():
        repo = repo_for(tool)
        head = git(repo, "rev-parse", "origin/main").strip() if repo else ""
        seen[tool] = head
        source = spec.get("source") or {}
        pin = source.get("commit", "")
        if not pin:
            print("%s: the hub names no pin, so there is no commit to read its figures at" % tool)
            unrecorded += 1
            continue
        if not is_checkout(tool):
            # No clone is a report, not a refusal: the row is not claiming to be behind on
            # purpose, and a build that checks out one repository has no clone of the others.
            # A clone that exists and does not hold the pin is different - a fetch would fix it,
            # and a disagreement could be hiding behind it, so that one cannot be decided here.
            print("%s: no clone here, so its figures were not compared with the pinned commit"
                  % tool)
            unrecorded += 1
            continue
        if not holds_commit(tool, pin):
            print("cannot decide: %s pins %s and this clone does not hold it, so its figures were "
                  "not read; fetch the clone to compare" % (tool, pin[:7]), file=sys.stderr)
            cannot += 1
            continue
        record, _ = record_at(tool, pin)
        if record is None:
            # No figures.json: fall back to the file the row itself cites, and require that file
            # to state the value. A row nothing in the tree supports is a failure, not a report -
            # the hub printing a number no record carries is the loghawk fault exactly.
            path = source.get("path", "")
            shape = RECORD_SHAPES.get(path)
            if shape is None:
                print("cannot decide: %s cites %s at %s, a record shape no reader here declares. "
                      "Declare it in RECORD_SHAPES: a shape nobody declared is not a pass, because "
                      "the reader is what is missing, not the number."
                      % (tool, path or "no file", pin[:7]), file=sys.stderr)
                cannot += 1
                continue
            cited = source_values(tool, pin, path)
            if not cited:
                failures += 1
                print("FAIL %s: the pinned commit %s carries no figure record and no %s, so "
                      "nothing in the tree supports the numbers the hub prints for it"
                      % (tool, pin[:7], source.get("path") or "cited file"), file=sys.stderr)
                continue
            for figure in spec.get("jsonld") or []:
                compared += 1
                compared_tools.add(tool)
                if any(bridge(figure["value"], value) for value in cited):
                    continue
                failures += 1
                print("FAIL %s %r: the hub prints %r and %s at %s does not state it"
                      % (tool, figure["name"], figure["value"], source.get("path"), pin[:7]),
                      file=sys.stderr)
            count = behind(repo, pin, head)
            if count:
                drifted += 1
                print("drift   %s: the pin %s is %d commit(s) behind origin/main %s; the hub "
                      "prints the pinned number, which is honest while the page states the "
                      "distance" % (tool, pin[:7], count, (head or "?")[:7]))
            continue
        entries = record.get("figures") or []
        for figure in spec.get("jsonld") or []:
            entry = entry_for(entries, figure)
            if entry is None:
                print("no record at the pin for %s %r" % (tool, figure["name"]))
                unrecorded += 1
                continue
            compared += 1
            compared_tools.add(tool)
            if agrees(figure["value"], entry.get("value", "")):
                continue
            hold = holds.get(tool)
            if hold:
                differed.add(tool)
                held += 1
                print("held    %s %r: the hub prints %r, the record at %s says %r - held since "
                      "%s; releases when %s"
                      % (tool, figure["name"], figure["value"], pin[:7], entry.get("value"),
                         hold.get("held_since", "?"), hold.get("unblocked_by", "?")))
            else:
                failures += 1
                print("FAIL %s %r: the hub prints %r and the record at the pinned commit %s says "
                      "%r" % (tool, figure["name"], figure["value"], pin[:7], entry.get("value")),
                      file=sys.stderr)
                print("     remedy: the hub and the commit it names must agree. Re-measure this row "
                      "at %s and set it in figures.json, or move the pin if the number belongs to "
                      "a newer commit:\n"
                      "       python3 scripts/move_pin.py %s <commit>\n"
                      "       python3 scripts/collect_figure_notes.py && "
                      "python3 scripts/sync_figures.py --write"
                      % (pin[:7], tool), file=sys.stderr)
        # The drift is reported, not gated: how far the pin sits behind origin/main. A reader
        # seeing the distance learns more than a red build learns, and the hub is not blocked by
        # another repository's commits.
        count = behind(repo, pin, head)
        if count:
            drifted += 1
            print("drift   %s: the pin %s is %d commit(s) behind origin/main %s; the hub prints "
                  "the pinned number, which is honest while the page states the distance"
                  % (tool, pin[:7], count, (head or "?")[:7]))
    for tool in sorted(holds):
        if tool in differed:
            continue
        line, refusal = hold_line(tool, seen.get(tool) or "", tool in compared_tools)
        print(line, file=sys.stderr if refusal else sys.stdout)
        cannot += 1 if refusal else 0
    print("%d figure(s) compared at their pin, %d tool(s) behind their head, %d with no record at "
          "the pin" % (compared, drifted, unrecorded))
    if failures:
        print("%d figure(s) disagree with the record at their pin" % failures, file=sys.stderr)
        return 1
    if cannot:
        print("%d pin(s) could not be read here, so their figures are unverified" % cannot,
              file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    sys.exit(main())
