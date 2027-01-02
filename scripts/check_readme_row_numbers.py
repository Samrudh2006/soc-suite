#!/usr/bin/env python3
"""Report README table rows that state a number their own named source file does not carry.

This is a report, not a guard, until it has been refined and tested: its resolver is still
naive about percentages stored as fractions, JSON pointers that stop short of the node holding
the number, and a source cell that is prose. A guard that reports 37 problems, most of them
noise, is one people switch off. docs/readme-check-findings.md records the first run.

A README row is a claim with a footnote: "Read from `eval/results.json` -> `suites[0]`".
The page guards check the built pages; this checks the markdown the pages are built from,
row by row, against the file each row names. Three failures, worded apart because they are
different defects:

  STALE                     the row states a number its named source does not carry, so the
                            number is from a run that has moved;
  UNOWNED                   the row states numbers and names no source, so nothing can ever
                            check it - the case where nobody chose the file;
  RIGHT NUMBER, WRONG COLUMN
                            the row states a number that is real, but belongs to a different
                            row's source. A pair check passes this; a column check catches it.

Cross-repository rows name the repository in the source cell: `loghawk:eval/results.json`.
Such a source is read at the commit this repository pins that repository at, not at its
origin/main, because a number checked against a newer commit than the one drawn is stale in
the way the pin exists to prevent.

This repository's own rows are read at HEAD - the commit under test - and never at origin/main.
Reading them at the base branch meant a commit that fixed a stale row could not pass the guard
that checks it: the fix was invisible to the check until it was already pushed (2026-12-30,
found in the fleet audit; dangle and PhishScope had already met the same fault).

    python3 scripts/readme_numbers_report.py --repo .
    python3 scripts/readme_numbers_report.py --repo ../loghawk --ref origin/main
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import repo_paths  # noqa: E402

NUMBER = re.compile(r"\d[\d,]*(?:\.\d+)?")
SOURCE = re.compile(r"`?(?:([A-Za-z0-9_.-]+):)?`?`?([\w./-]+\.(?:json|csv|md|txt|html))`?"
                    r"(?:\s*(?:->|→)\s*`?([\w.\[\]#:-]+)`?)?")
CELL = re.compile(r"^\|(.*)\|\s*$")
POINTER = re.compile(r"([A-Za-z_][\w-]*)((?:\[\d+\])*)")
SOURCE_HEADER = re.compile(r"read from|source", re.I)


def git(repo: str, *args: str) -> str:
    result = subprocess.run(["git", "-C", repo] + list(args), capture_output=True, text=True)
    if result.returncode != 0:
        raise SystemExit("git %s failed in %s: %s" % (" ".join(args), repo, result.stderr.strip()))
    return result.stdout


def norm(number: str) -> str:
    number = str(number).replace(",", "").rstrip(".")
    if "." in number:
        number = number.rstrip("0").rstrip(".")
    return number


def rounds_to(stated: str, known: set[str]) -> bool:
    """Does a number written to fewer places match a source value written to more?

    A row says 0.413 and the file says 0.4134. Comparing the strings calls that stale, and it
    is not: the row rounded. Only the places the row actually wrote are compared.
    """
    try:
        value = float(stated.replace(",", ""))
    except ValueError:
        return False
    places = len(stated.split(".")[1]) if "." in stated else 0
    if places == 0:
        return False
    for other in known:
        try:
            theirs = float(other)
        except ValueError:
            continue
        if abs(round(theirs, places) - value) < 1e-9:
            return True
    return False


SIZE_UNIT = re.compile(r"(?:MB|MiB|GB|GiB|bytes?|KB|KiB)\b", re.I)


def carries_a_size(stated: str, row_text) -> bool:
    """Is this number, where it stands, the one the row is stating a size for?

    On 2027-01-02 a throughput row stating 999,999 lines per second was accepted because the
    source's peak-memory cell says "1" MB and 1 MB is 1,000,000 bytes, within 0.1% of 999,999.
    The conversion came out as a NOTE, and a note does not fail, so a wrong throughput figure sat
    on the page beside a right corpus size and the guard called it fine. The number has to be the
    one the size belongs to: a size elsewhere in the row is a different quantity.
    """
    pattern = re.escape(stated) + r"\s*(?:[a-zA-Z]+\s*)?(?:MB|MiB|GB|GiB|bytes?|KB|KiB)\b"
    text = row_text if isinstance(row_text, str) else " ".join(str(part) for part in row_text or [])
    return re.search(pattern, text, re.I) is not None


def scaled(stated: str, known: set[str], row_text="") -> tuple[float, str] | None:
    """A row in MB against a file in bytes, or the reverse."""
    try:
        value = float(stated.replace(",", ""))
    except ValueError:
        return None
    if not carries_a_size(stated, row_text):
        return None
    # Only a byte count against a megabyte count, and only when the byte count is large enough
    # that the conversion is unambiguous. A "1 against 1004" match is arithmetic, not a unit.
    for factor, name in ((1e6, "bytes against MB"), (1e-6, "MB against bytes")):
        for other in known:
            try:
                theirs = float(other)
            except ValueError:
                continue
            if abs(theirs) < 1e5 and factor < 1:
                continue
            if theirs and abs(theirs * factor - value) <= max(abs(value) * 0.001, 0.05):
                return (theirs, name)
    return None


def numbers_of(node) -> set[str]:
    """Every number in a pointed node, including numbers inside strings."""
    out: set[str] = set()
    if isinstance(node, dict):
        for value in node.values():
            out |= numbers_of(value)
    elif isinstance(node, list):
        for value in node:
            out |= numbers_of(value)
    elif isinstance(node, bool) or node is None:
        pass
    elif isinstance(node, (int, float)):
        out.add(norm(str(node)))
    else:
        out |= {norm(n) for n in NUMBER.findall(str(node))}
    return out


# A number can appear at the pin and still be in the wrong role. On 2026-12-30 a row stated
# "precision 0.9500 / recall 0.9404 ... against 0.9562 / 0.9334", and 0.9404 is a recall at one
# commit, 0.9562 a precision at another, 0.9334 a recall at a third, and the F1 implied by the
# first two (0.9482) was not the 0.9334 the row printed. Every number was somewhere at some pin,
# so a check that only asks "does this appear" passed it. Two things catch that: the field a
# number is stored under has to match the word the row puts in front of it, and an F1 stated
# beside a precision and a recall has to be the F1 those two imply.
ROLE_STATED = re.compile(r"(precision|recall|f1|auc|accuracy)\W{0,4}\**\s*(\d[\d,]*(?:\.\d+)?)",
                         re.I)
ROLE_FIELDS = {"precision": ("precision",), "recall": ("recall",), "f1": ("f1", "f1_score"),
               "auc": ("auc", "roc_auc"), "accuracy": ("accuracy",)}


def numbers_with_keys(node, key: str = "", out: dict | None = None) -> dict:
    """Which field names each number is stored under, for the role check."""
    out = {} if out is None else out
    if isinstance(node, dict):
        for k, value in node.items():
            numbers_with_keys(value, str(k), out)
    elif isinstance(node, list):
        for value in node:
            numbers_with_keys(value, key, out)
    elif isinstance(node, (int, float)) and not isinstance(node, bool):
        out.setdefault(norm(str(node)), set()).add((key or "").lower())
    return out


def source_roles(repo: str, name: str, path: str, pointer: str, cache: dict) -> dict | None:
    """The number -> field-name map for a JSON source; CSV is keyed by its column header."""
    key = ("roles", name, path, pointer)
    if key in cache:
        return cache[key]
    got = source_text(repo, name, path, pointer, cache)
    if got is None:
        cache[key] = None
        return None
    raw, path = got
    roles: dict = {}
    if path.endswith(".json"):
        try:
            roles = numbers_with_keys(walk(json.loads(raw), pointer))
        except ValueError:
            roles = {}
    elif path.endswith(".csv"):
        lines = [line for line in raw.splitlines() if line.strip()]
        if lines:
            header = [h.strip().lower() for h in lines[0].split(",")]
            for line in lines[1:]:
                for column, value in zip(header, line.split(",")):
                    if re.fullmatch(r"-?\d+(?:\.\d+)?(?:e[-+]?\d+)?", value.strip()):
                        roles.setdefault(norm(value.strip()), set()).add(column)
    cache[key] = roles
    return roles


def walk(doc, pointer: str):
    node = doc
    if not pointer:
        return node
    for name, indexes in POINTER.findall(pointer):
        if isinstance(node, dict) and name in node:
            node = node[name]
        else:
            return None
        for index in re.findall(r"\[(\d+)\]", indexes):
            if isinstance(node, list) and int(index) < len(node):
                node = node[int(index)]
            else:
                return None
    return node


def default_ref(repo: str) -> str:
    """HEAD: the commit being checked, not the branch it will land on.

    This used to prefer origin/main whenever the clone had one, which meant the rows of the
    commit under test were read from the base branch. On a push that is the commit before it:
    the change that fixes a stale row was invisible to the check until it had already been
    pushed, and the guard failed for the thing it was about to fix. HEAD is the commit the
    reader will get; origin/main belongs to the sibling reads, where the pin decides the ref.

    HEAD rather than the working tree, because a check about a commit reads what the commit
    carries: stage first, then check (--index checks exactly that), then commit.
    """
    return "HEAD"


PIN_OVERRIDE: dict = {}


def pin_of(repo: str, other: str) -> str | None:
    if other in PIN_OVERRIDE:
        return PIN_OVERRIDE[other]
    # This repository's own record of the pins, read at HEAD for the same reason the rows are:
    # a commit that moves a pin must be judged against the pin it carries, not the one it is
    # about to replace.
    for path in ("figures.json", "results/figures.json"):
        try:
            doc = json.loads(git(repo, "show", "HEAD:%s" % path))
        except (SystemExit, ValueError):
            continue
        spec = (doc.get("tools") or {}).get(other) or {}
        commit = (spec.get("source") or {}).get("commit")
        if commit:
            return commit
    return None


def source_text(repo: str, name: str, path: str, pointer: str, cache: dict) -> tuple | None:
    """(text, resolved path) for a row's named source, or None when it does not resolve."""
    key = ("text", name, path, pointer)
    if key in cache:
        return cache[key]
    target = repo
    ref = default_ref(repo)
    # A lane that writes "phishscope/weights.json" inside phishscope means weights.json: the
    # path repeats the repository it is already in. Strip it rather than resolve a doubled path.
    own = os.path.basename(repo.rstrip("/"))
    strip = (name or own).lower()
    # A path may repeat the repository it is already in ("phishscope/weights.json" inside
    # phishscope) or may genuinely live in a subdirectory of that name. Try the path as written
    # first, then the stripped one, so neither reading is lost.
    candidates = [path]
    if path.lower().startswith(strip + "/"):
        candidates.append(path[len(strip) + 1:])
    if name and name != own:
        target = repo_paths.sibling(name)
        if not target:
            cache[key] = None
            return None
        ref = pin_of(repo, name) or "origin/main"
    raw = None
    for candidate in candidates:
        result = subprocess.run(["git", "-C", target, "show", "%s:%s" % (ref, candidate)],
                                capture_output=True, text=True)
        if result.returncode == 0:
            raw = result.stdout
            path = candidate
            break
    if raw is None:
        cache[key] = None
        return None
    cache[key] = (raw, path)
    return cache[key]


def source_numbers(repo: str, name: str, path: str, pointer: str, cache: dict) -> set[str] | None:
    key = (name, path, pointer)
    if key in cache:
        return cache[key]
    got = source_text(repo, name, path, pointer, cache)
    if got is None:
        cache[key] = None
        return None
    raw, path = got
    if path.endswith(".json") and "#count:" in pointer:
        # "labels#count:known-real" is a count of entries, not a path to a number.
        label = pointer.split("#count:", 1)[1]
        try:
            doc = json.loads(raw)
        except ValueError:
            cache[key] = None
            return None
        entries = doc.get("labels") or {}
        cache[key] = {str(sum(1 for value in entries.values()
                              if (value.get("label") if isinstance(value, dict) else value) == label))}
        return cache[key]
    if path.endswith(".json"):
        try:
            node = walk(json.loads(raw), pointer)
        except ValueError:
            cache[key] = None
            return None
        cache[key] = numbers_of(node) if node is not None else None
    else:
        # In a CSV a comma separates fields, so it is not a thousands separator: reading
        # "191,0,191,0.0" as one number hid 191 entirely and reported the row as stale.
        text = raw.replace(",", " ") if path.endswith(".csv") else raw
        cache[key] = {norm(n) for n in NUMBER.findall(text)}
    return cache[key]


COMMAND = re.compile(r"^(?:\$\s*)?(?:npm|npx|node|python3?|pytest|make|cargo|go|dotnet|ruby|"
                     r"bash|sh|curl|docker|git|uv|poetry|pip)\b", re.I)


def index_snapshot(repo: str) -> str:
    """A commit made from the index, so the rows checked are the rows this commit carries.

    Checking the working tree tests what is on disk; checking HEAD tests yesterday's file. A row
    changed in the commit under test has to be read from the index snapshot or it passes for the
    wrong reason.
    """
    tree = git(repo, "write-tree").strip()
    return git(repo, "commit-tree", tree, "-p", "HEAD", "-m", "index snapshot").strip()


def rows_of(text: str):
    """(row label, cells, header cells) for every markdown table row with a source column."""
    header = None
    for line in text.splitlines():
        if line.startswith("#"):
            section = line.lstrip("#").strip()
            header = None
            yield ("section", section, None)
            continue
        if not line.strip().startswith("|"):
            header = None
            continue
        cells = [c.strip() for c in CELL.match(line.strip()).group(1).split("|")] if CELL.match(line.strip()) else []
        if not cells or all(set(c) <= set("-: ") for c in cells):
            continue
        if header is None:
            header = cells
            continue
        yield ("row", header, cells)


def check(repo: str, ref: str = "") -> tuple[list[str], int, int]:
    ref = ref or default_ref(repo)
    text = git(repo, "show", "%s:README.md" % ref)
    problems: list[str] = []
    cache: dict = {}
    notes: list[str] = []
    claims = {}
    try:
        claims = json.loads(git(repo, "show", "%s:docs/readme-claims.json" % ref))
    except (SystemExit, ValueError):
        claims = {}
    sections = {k.lower(): v for k, v in (claims.get("sections") or {}).items()}
    # A row can be declared not-a-detection-figure - a self-test count, a generator case count -
    # in docs/readme-claims.json. Such a row is reported as a NOTE, not as stale: a check that
    # cannot tell a self-test count from a detection figure must say so rather than make a lane
    # reword a correct sentence to get past it.
    not_figures = {k.lower(): v for k, v in (claims.get("not_detection_figures") or {}).items()}
    parsed = []
    notes: list[str] = []
    section = ""
    for kind, header, cells in rows_of(text):
        if kind == "section":
            section = header
            continue
        if not any(SOURCE_HEADER.search(h) for h in header):
            continue
        column = next(i for i, h in enumerate(header) if SOURCE_HEADER.search(h))
        if column >= len(cells):
            continue
        label = cells[0].replace("*", "").strip()
        # The first cell is the row's label and, on every README here, a cell a claim can sit in:
        # "| **191** held-out modern legitimate messages | ... |". Dropping it meant the detail and
        # command cells were compared and a claim stated first was never read. A year range in a
        # label is a period, not a figure - "2024-2026 mailing-list mail" read as two claims and
        # was reported against the wrong column, the shape of a report a reader stops trusting.
        YEAR_RANGE = re.compile(r"\b(?:19|20)\d{2}\s*[-–/]\s*(?:19|20)\d{2}\b")
        body = [YEAR_RANGE.sub(" ", c) if i == 0 else c
                for i, c in enumerate(cells) if i != column]
        # A one-digit number ("1 of 300", "0 false positives") appears in every file on the
        # page; it cannot be evidence that a row is stale or in the wrong column.
        if label.lower() in not_figures:
            notes.append("NOTE %r: %s - not compared against a result file" %
                         (label, not_figures[label.lower()]))
            continue
        # "per 1,000 events" is a scale, not a measurement: 1,000 appears in every row that
        # states a rate, so it says nothing about where a number belongs.
        body = [re.sub(r"per\s+1,?000", "per thousand", cell) for cell in body]
        stated = {norm(n) for cell in body for n in NUMBER.findall(cell)
                  if norm(n) not in ("0", "1")}
        found = SOURCE.findall(cells[column])
        matches = []
        for name, path, pointer in found:
            if not name and sections.get(section.lower()):
                name = sections[section.lower()]
            matches.append((name, path, pointer))
        # A row may name more than one file - the metrics in one, the corpus total in another.
        # Every named file is read and their numbers are unioned; a row is only unowned when it
        # names none.
        parsed.append((label, stated, matches, body))

    owned: list[tuple[str, set[str]]] = []
    for label, stated, matches, body in parsed:
        if not matches:
            cell = cells[column].strip().strip("`")
            if cell and COMMAND.match(cell):
                # A table that tells a reader "npm test" is more useful than one naming a JSON
                # pointer, and making every README machine-shaped to satisfy a checker is the
                # wrong trade. A command is reported and not failed.
                problems.append("NOTE %r: names the command %r, not a file - it cannot be "
                                "checked here and this is not a defect" % (label, cell))
                continue
            if stated:
                problems.append("UNOWNED %r: states %s and names no source file, so nothing can "
                                "check it" % (label, ", ".join(sorted(stated)[:4])))
            continue
        known: set[str] = set()
        roles: dict = {}
        resolved = False
        for name, path, pointer in matches:
            numbers = source_numbers(repo, name, path, pointer or "", cache)
            if numbers is None:
                problems.append("UNOWNED %r: names %s%s, which does not resolve" %
                                (label, (name + ":" if name else ""), path))
                continue
            resolved = True
            known |= numbers
            for number, keys in (source_roles(repo, name, path, pointer or "", cache) or {}).items():
                roles.setdefault(number, set()).update(keys)
        # A number can be present in the source and still be in the wrong role, and an F1 can be
        # stated beside a precision and a recall that do not imply it. Check both per clause, so
        # two runs described in one row are compared against themselves and not each other.
        for cell in body:
            for clause in cell.split(";"):
                pairs = [(m.group(1).lower(), norm(m.group(2)))
                         for m in ROLE_STATED.finditer(clause)]
                if not pairs:
                    continue
                for role, number in pairs:
                    keys = roles.get(number)
                    if not keys:
                        continue
                    if not any(field in key for key in keys for field in ROLE_FIELDS[role]):
                        problems.append(
                            "ROLE %r: states %s as a %s, and the source stores that number under "
                            "%s" % (label, number, role, ", ".join(sorted(keys))))
                stated_roles = {role: number for role, number in pairs}
                if {"precision", "recall", "f1"} <= set(stated_roles):
                    try:
                        precision = float(stated_roles["precision"])
                        recall = float(stated_roles["recall"])
                        f1 = float(stated_roles["f1"])
                    except ValueError:
                        continue
                    if precision + recall:
                        implied = 2 * precision * recall / (precision + recall)
                        if abs(implied - f1) > 0.002:
                            problems.append(
                                "F1 %r: states precision %s / recall %s / F1 %s, and the first "
                                "two imply %.4f - the three are not one measurement"
                                % (label, stated_roles["precision"], stated_roles["recall"],
                                   stated_roles["f1"], implied))
        if not resolved:
            continue
        owned.append((label, known))

    checked = 0
    for label, stated, matches, row_text in parsed:
        if not matches:
            continue
        known = set()
        names = []
        for name, path, pointer in matches:
            numbers = source_numbers(repo, name, path, pointer or "", cache)
            if numbers is None:
                continue
            known |= numbers
            names.append("%s%s" % (name + ":" if name else "", path))
        if not names:
            continue
        name = names[0]
        for number in sorted(stated):
            checked += 1
            if number in known or rounds_to(number, known):
                continue
            # A small integer turns up in half the files on a page: 5 and 50 are not evidence
            # that a number sat under the wrong header. Only a distinctive number - three or
            # more digits, or a decimal - is worth calling a column error.
            distinctive = len(number.split(".")[0]) >= 3 or "." in number
            elsewhere = [other for other, theirs in owned
                         if other != label and number in theirs] if distinctive else []
            unit = None
            try:
                value = float(number)
            except ValueError:
                value = None
            if value is not None and ("." in number or value != int(value)):
                for other_unit, label_unit in ((value / 100, "a fraction"), (value * 100, "a percentage")):
                    if ("%g" % other_unit) in known:
                        unit = (other_unit, label_unit)
                        break
            if unit is None:
                scale = scaled(number, known, row_text)
                if scale is not None:
                    problems.append("NOTE UNIT %r: states %s, and the source carries %g - %s" %
                                    (label, number, scale[0], scale[1]))
                    continue
            if unit is not None:
                problems.append("UNIT %r: states %s, and the source carries %g - the row says a "
                                "percentage where the file stores %s, or the reverse"
                                % (label, number, unit[0], "a fraction" if unit[1] == "a fraction"
                                   else "a percentage"))
                continue
            if elsewhere:
                problems.append("RIGHT NUMBER, WRONG COLUMN %r: states %s, which is real but belongs "
                                "to %r" % (label, number, elsewhere[0]))
            else:
                problems.append("STALE %r: states %s and %s does not carry it" %
                                (label, number, ", ".join(names)))
    # A unit mismatch is information, not a defect: the row states the right number in the unit
    # a reader wants and the file stores it in another. It is printed as a note and does not fail.
    problems = notes + [("NOTE " + p if p.startswith("UNIT ") else p) for p in problems]
    return problems, len(parsed), checked


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--repo", default=".")
    ap.add_argument("--ref", default="", help="git ref to read (default HEAD, the commit under test)")
    ap.add_argument("--index", action="store_true",
                    help="read the index snapshot, which is what a commit would carry")
    ap.add_argument("--pin", action="append", default=[], metavar="TOOL=COMMIT",
                        help="read this tool's sources at COMMIT instead of the pin this "
                             "repository's HEAD carries; a pin move asks this before it writes")
    args = ap.parse_args(argv)
    for pair in args.pin:
        tool, _, commit = pair.partition("=")
        if tool and commit:
            PIN_OVERRIDE[tool] = commit
    repo = os.path.abspath(args.repo)
    name = os.path.basename(repo.rstrip("/"))
    try:
        ref = index_snapshot(repo) if args.index else args.ref
        problems, rows, checked = check(repo, ref)
    except SystemExit as exc:
        # This branch used to print "skip" and return 0, which reads to a sweep as a pass over a
        # repository whose rows were never looked at. The rows were not checked, so the answer is
        # cannot-decide, and check_no_silent_skips.py refuses the old shape by name.
        print("cannot decide: %s could not be read (%s), so its README rows were not checked"
              % (name, exc))
        return 3
    # A unit note is not a defect: the row states the right number in the unit a reader wants,
    # and the file stores it in another. It is worth printing and not worth failing.
    notes = [p for p in problems if p.startswith("NOTE")]
    failures = [p for p in problems if not p.startswith("NOTE")]
    for note in notes:
        print("  .", note)
    for problem in failures:
        print("  -", problem)
    kinds = {}
    for problem in failures:
        kinds[problem.split(" ")[0].rstrip(":")] = kinds.get(problem.split(" ")[0].rstrip(":"), 0) + 1
    print("%-14s %d row(s) with a named source, %d number(s) checked, %d problem(s), %d note(s)%s"
          % (name, rows, checked, len(failures), len(notes),
             "".join(" %s=%d" % (k, v) for k, v in sorted(kinds.items()))))
    if checked == 0:
        print("  - EXAMINED NOTHING %s: no row with a named source and a number, so this run is "
              "not a pass" % name)
        return 1
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
