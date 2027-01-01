#!/usr/bin/env python3
"""Fail when an SVG draws a number that its repository's figures.json does not state.

An SVG is neither a page nor an image, and that is the whole reason this check exists. A page
guard reads HTML; an image guard can only compare a hash against what the image was built from.
Numbers inside an SVG's text nodes are read by neither, so chainfish's header drew "210 of 29"
above "CASE PACKS VERIFY" while its evaluation said 29 of 29, and it survived every guard run of
the session. Four more repositories were drawing a stale or unowned number when this was written.

Two failures, deliberately worded apart:

  STALE    the SVG draws a number under a label whose figure now says something else - the same
           failure as a stale page, in a place no page guard looks;
  UNOWNED  no figures.json entry owns the number at all, so nothing can ever check it.

Tags are stripped before numbers are read, so a figure split across <tspan> elements is seen as
one number rather than as fragments. A claims file (docs/svg-claims.json) may name, per SVG, the
figures it draws; a number in a claimed SVG that no claim names is reported as a third failure,
so a new figure cannot be added to a picture without being registered.

    python3 scripts/check_svg_claims.py --repo ../loghawk
    python3 scripts/check_svg_claims.py --repos-dir ..
    python3 scripts/check_svg_claims.py --repo . --strict-unowned    # fail on unowned too
"""

from __future__ import annotations

import argparse
import html
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import repo_paths  # noqa: E402

NUMBER = re.compile(r"\d[\d,]*(?:\.\d+)?")
TAG = re.compile(r"<[^>]+>")
STOP = {"the", "and", "for", "with", "from", "per", "are", "was", "not", "its", "one", "two",
        "all", "our", "you", "this", "that", "each", "every", "has", "have", "its", "into",
        "across", "over", "than", "then", "they", "them", "who", "what", "when", "where"}


def svg_text(path: str) -> str:
    raw = open(path, encoding="utf-8", errors="replace").read()
    raw = re.sub(r"<script.*?</script>|<style.*?</style>", " ", raw, flags=re.S | re.I)
    text = TAG.sub(" ", raw)
    return re.sub(r"\s+", " ", text).strip()


def git(repo: str, *args: str) -> str:
    result = subprocess.run(["git", "-C", repo] + list(args), capture_output=True, text=True)
    if result.returncode != 0:
        raise SystemExit("git %s failed in %s: %s" % (" ".join(args), repo, result.stderr.strip()))
    return result.stdout


def figures_of(repo: str, ref: str = "HEAD") -> list[dict]:
    """The owning entries, read at a ref so a stale checkout cannot answer for it."""
    for path in ("results/figures.json", "figures.json"):
        try:
            raw = git(repo, "show", "%s:%s" % (ref, path))
        except SystemExit:
            continue
        try:
            doc = json.loads(raw)
        except ValueError:
            return []
        if doc.get("figures"):
            return doc["figures"]
        # The hub keeps its figures under tools[*].jsonld rather than in one list; a claim
        # names them the same way either way.
        return [{"name": prop["name"], "value": prop["value"]}
                for spec in (doc.get("tools") or {}).values()
                for prop in (spec.get("jsonld") or [])]



def svgs_of(repo: str) -> list[str]:
    out = git(repo, "ls-tree", "-r", "--name-only", "HEAD")
    return sorted(p for p in out.splitlines() if p.lower().endswith(".svg"))


def svg_text(repo: str, path: str) -> str:
    raw = git(repo, "show", "HEAD:%s" % path)
    raw = re.sub(r"<script.*?</script>|<style.*?</style>", " ", raw, flags=re.S | re.I)
    return re.sub(r"\s+", " ", html.unescape(TAG.sub(" ", raw))).strip()


def svg_raw(repo: str, path: str) -> str:
    """The picture's markup, before the tags are stripped.

    groups_of needs the <g> elements, and svg_text has already removed them: calling it on
    flattened text returned the whole picture as one group, so every label matched every
    number and the label binding did nothing. The groups are read from here instead.
    """
    raw = git(repo, "show", "HEAD:%s" % path)
    return re.sub(r"<script.*?</script>|<style.*?</style>", " ", raw, flags=re.S | re.I)


def svg_flat(fragment: str) -> str:
    """The words a reader sees in one part of a drawing."""
    # An ampersand is written &amp; in markup; a label in the claims file is written plainly,
    # so unescape before comparing or every "ATT&CK" label reads as missing.
    return re.sub(r"\s+", " ", html.unescape(TAG.sub(" ", fragment))).strip()


def norm(number: str) -> str:
    """The number as a value, so 0.000 and 0 are the same number.

    A figure says "0.000" and its picture says "0 of 11"; both draw a zero. Comparing the
    literal strings called that stale and unclaimed at once.
    """
    number = str(number).replace(",", "").rstrip(".")
    if "." in number:
        number = number.rstrip("0").rstrip(".")
    return number


def numbers_in(value) -> set[str]:
    return {norm(n) for n in NUMBER.findall(str(value))}


def drawn_numbers(text: str) -> list[tuple[str, str]]:
    """Every number a reader sees, with the words beside it, identifiers and ticks dropped."""
    found, seen = [], {}
    for match in NUMBER.finditer(text):
        before = text[max(0, match.start() - 1):match.start()]
        # A hyphen between digits is how a range is written: in "0.019-0.243" the second
        # number is a figure, and skipping it hid an upper bound the header draws. It is only
        # part of an identifier when the character before it is not a digit.
        in_range = before == "-" and match.start() >= 2 and text[match.start() - 2].isdigit()
        if before and (before.isalnum() or (before in "-_./" and not in_range)):
            continue
        drawn = match.group(0).replace(",", "").rstrip(".")
        seen[drawn] = seen.get(drawn, 0) + 1
        if len(drawn) <= 3 and seen[drawn] > 1:
            continue
        context = " ".join(text[max(0, match.start() - 40):match.end() + 60].split())
        found.append((match.group(0), context))
    return found


GROUP = re.compile(r"<g\b[^>]*>(.*?)</g>", re.S)


def groups_of(text: str) -> list[str]:
    """The picture's groups, each with its own text, so a number can be bound to a label.

    A number that exists in figures.json but is drawn under the wrong label is the failure the
    README check calls "right number, wrong column", one layer out. Four lanes had already built
    that binding into their own header checks; it belongs here, where every lane gets it.
    """
    out = [svg_flat(inner) for inner in GROUP.findall(text)]
    return out or [text]


def claim_of(entry) -> tuple[str, str | None, float]:
    """A claim is a figure name, or an object naming the label it is drawn with and a scale."""
    if isinstance(entry, str):
        return entry, None, 1.0
    name = entry.get("figure") or entry.get("name")
    label = entry.get("label")
    scale = float(entry.get("scale", 1.0) or 1.0)
    return name, label, scale


def scaled_value(value, scale: float) -> str | None:
    """The number a picture should draw for a value stored in another unit."""
    match = NUMBER.search(str(value))
    if match is None:
        return None
    try:
        number = float(match.group(0).replace(",", ""))
    except ValueError:
        return None
    drawn = number * scale
    text = ("%.6f" % drawn).rstrip("0").rstrip(".")
    return text or "0"


def drawn_match(expected: str | None, drawn: set) -> str | None:
    """The drawn number this figure is, to the places the drawing wrote it.

    The file says 0.1042 and the header has room for 0.104. Comparing the strings calls that
    stale and it is not: the drawing rounded. The comparison is made at the drawn number's
    precision, which is the only precision the picture claims.
    """
    if expected is None:
        return None
    if norm(expected) in drawn:
        return expected
    try:
        want = float(str(expected).replace(",", ""))
    except ValueError:
        return None
    for shown in drawn:
        places = len(shown.split(".")[1]) if "." in shown else 0
        if not places:
            continue
        try:
            if round(want, places) == float(shown.replace(",", "")):
                return shown
        except ValueError:
            continue
    return None


def pin_of(repo: str, other: str) -> str | None:
    """The commit this repository pins `other` at, when its figures record one.

    A cross-repository claim must be read at the pin, not at the sibling's origin/main: a
    number checked against a newer commit than the one drawn is the same staleness the pin
    exists to prevent.
    """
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


def resolve_claim(name: str, by_name: dict, repo: str) -> dict | None:
    """A claim names a figure here, or another repository's with "repo:Figure name".

    The hub's header draws loghawk's held-out coverage and its held-out request count,
    which are loghawk's measurements and not the hub's. Naming them across repositories
    keeps one owner per number instead of copying them into the hub to satisfy a check.
    """
    if name in by_name:
        return by_name[name]
    if ":" in name:
        other, figure = name.split(":", 1)
        sibling = repo_paths.sibling(other)
        if sibling:
            pin = pin_of(repo, other)
            entries = (figures_of(sibling, pin) if pin else []) or figures_of(sibling) or []
            for entry in entries:
                if entry["name"] == figure:
                    return entry
    return None


def check(repo: str, strict_unowned: bool) -> tuple[list[str], int, bool, int]:
    figures = figures_of(repo)
    by_name = {entry["name"]: entry for entry in figures}
    claims_path = os.path.join(repo, "docs", "svg-claims.json")
    claims = {}
    if os.path.isfile(claims_path):
        claims = json.load(open(claims_path, encoding="utf-8"))
    # No fallback to HEAD. It was there so a run could see a claims file that only exists
    # in the commit, and it made a deleted claims file invisible: the worktree is what a
    # commit would carry, and the SVGs beside it were already read from the worktree, so
    # the two halves of the comparison came from different trees. Found by a case that
    # removed the file and watched the guard pass.
    svgs = svgs_of(repo)
    problems = []
    examined = 0
    for path in svgs:
        text = svg_text(repo, path)
        named = claims.get(path)
        drawn = drawn_numbers(text)
        if not named:
            # No claim yet: print what a claim would have to account for, and do not fail.
            # A lane reads this once and writes docs/svg-claims.json from it.
            if drawn:
                print("advisory %s: %d number(s) drawn, no claim: %s"
                      % (path, len(drawn),
                         "; ".join("%r" % number for number, _ in drawn[:6])))
            if strict_unowned and drawn:
                problems.append("UNOWNED %s: %d number(s) drawn and no claim names the figures "
                                "they come from, starting %r"
                                % (path, len(drawn), drawn[0][0]))
            continue
        shown = set()
        groups = groups_of(svg_raw(repo, path))
        examined += len(named) + len(drawn)
        for claim in named:
            name, label, scale = claim_of(claim)
            entry = resolve_claim(name, by_name, repo)
            if entry is None:
                problems.append("UNOWNED %s: claims %r, which results/figures.json does not "
                                "carry" % (path, name))
                continue
            want = numbers_in(entry["value"])
            headline = NUMBER.search(str(entry["value"]))
            expected = scaled_value(entry["value"], scale)
            drawn_set = {norm(n) for n, _ in drawn}
            rounded = drawn_match(expected, drawn_set)
            if rounded is not None:
                expected = rounded
            if headline is None:
                problems.append("STALE %s: claims %r = %r, which holds no number"
                                % (path, name, entry["value"]))
                continue
            if expected is None:
                problems.append("STALE %s: claims %r = %r, which cannot be scaled"
                                % (path, name, entry["value"]))
                continue
            shown.add(norm(expected))
            if label:
                # The number must sit in the same group as the label it is claimed under. A
                # figure found elsewhere in the picture is drawn away from its label, which is
                # a different defect from a stale one and reads differently.
                wanted_label = " ".join(str(label).split()).lower()
                holding = [g for g in groups if wanted_label in " ".join(g.split()).lower()]
                if not holding:
                    problems.append("UNLABELLED %s: claims %r under the label %r, which the "
                                    "picture does not draw" % (path, name, label))
                    continue
                if not any(norm(expected) in {norm(n) for n, _ in drawn_numbers(g)}
                           for g in holding):
                    elsewhere = norm(expected) in drawn_set
                    problems.append(
                        "WRONG LABEL %s: %r is drawn, but not with %r%s"
                        % (path, entry["value"], label,
                           " - it sits under a different label" if elsewhere
                           else " - the picture draws something else there"))
                    continue
            elif norm(expected) not in drawn_set:
                problems.append("STALE %s: claims %r = %r and does not draw %r"
                                % (path, name, entry["value"], expected))
            shown |= want
        label_numbers = {norm(k) for k in ((claims.get("label_numbers") or {}).get(path) or {})}
        for number, context in drawn:
            if norm(number) not in shown and norm(number) not in label_numbers:
                problems.append("UNCLAIMED %s: draws %r in %r and no claim accounts for it"
                                % (path, number, context))
    return problems, len(svgs), bool(claims), examined


def drawn_in_tree(repo: str) -> list:
    """Every number drawn into an SVG in this tree, whether or not a claim owns it.

    The guard needs this to tell two states apart that both produce "0 numbers checked":
    a repository whose pictures state nothing (nothing to check, and a pass is honest)
    and a repository whose pictures state numbers with no claims file to own them
    (cannot decide, and a pass would be a lie).
    """
    found = []
    for path in svgs_of(repo):
        try:
            text = svg_text(repo, path)
        except OSError:
            continue
        for value, label in drawn_numbers(text):
            found.append((path, value, label))
    return found


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--repo", default=".", help="one repository to check")
    ap.add_argument("--repos-dir", default="", help="check every clone under this directory")
    ap.add_argument("--strict-unowned", action="store_true",
                    help="also fail on a number no figure owns")
    args = ap.parse_args(argv)

    repos = []
    if args.repos_dir:
        for name in sorted(os.listdir(args.repos_dir)):
            path = os.path.join(args.repos_dir, name)
            if os.path.isdir(path) and os.path.isdir(os.path.join(path, ".git")):
                repos.append(path)
    else:
        repos = [os.path.abspath(args.repo)]

    failures = 0
    undecided = 0
    for repo in repos:
        name = os.path.basename(repo.rstrip("/"))
        if not figures_of(repo):
            # Cannot decide is not a pass. This branch used to print skip and exit 0, which is
            # the "0 checks, ok" shape: a repository whose figures could not be read looked
            # clean. Say it cannot decide and fail, unless there is simply no claims file, which
            # prints its own advisory below.
            print("  - CANNOT DECIDE %s: no results/figures.json at origin/main, so nothing can "
                  "own a drawn number" % name)
            failures += 1
            continue
        problems, svg_count, has_claims, examined = check(repo, args.strict_unowned)
        stale = [p for p in problems if p.startswith("STALE")]
        unowned = [p for p in problems if p.startswith("UNOWNED")]
        unclaimed = [p for p in problems if p.startswith("UNCLAIMED")]
        for problem in problems:
            print("  -", problem)
        mislabelled = [p for p in problems if p.startswith(("WRONG LABEL", "UNLABELLED"))]
        print("%-14s %d svg(s), %d number(s) checked, %d stale, %d unowned, %d unclaimed, "
              "%d mislabelled%s"
              % (name, svg_count, examined, len(stale), len(unowned), len(unclaimed),
                 len(mislabelled),
                 "" if has_claims else "  (no docs/svg-claims.json: advisory only)"))
        if examined == 0 and not has_claims:
            drawn = drawn_in_tree(repo)
            if not drawn:
                # Nothing to check is not cannot-decide. A tree whose pictures state no
                # number has nothing for a claims file to own, and saying so is the honest
                # pass - the old advisory called that "not a pass" and exited 0.
                print("  nothing to check %s: no SVG in this tree states a number" % name)
            else:
                where = sorted({path for path, _value, _label in drawn})
                print("  - CANNOT DECIDE %s: %d number(s) drawn in %d svg(s) and no "
                      "docs/svg-claims.json to claim them (%s)"
                      % (name, len(drawn), len(where), ", ".join(where[:3])))
                undecided += 1
        elif examined == 0:
            # A claims file exists and nothing was compared: the check watched nothing.
            print("  - EXAMINED NOTHING %s: %d svg(s) and not one claimed number compared; "
                  "a pass here would be green while watching nothing" % (name, svg_count))
            failures += 1
        elif problems or (args.strict_unowned and unowned):
            # WRONG LABEL and UNLABELLED are problems too. Counting only STALE, UNOWNED and
            # UNCLAIMED here let a picture draw a figure under the wrong label, print the
            # problem, and still exit 0 - a guard that reports and passes.
            failures += 1
    if failures:
        return 1
    return 3 if undecided else 0


if __name__ == "__main__":
    raise SystemExit(main())
