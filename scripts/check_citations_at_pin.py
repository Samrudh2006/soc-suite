#!/usr/bin/env python3
"""Every figure cites the commit its tool is pinned at, or the row says why not.

A figure has two commits: the pin on the row, and the commit its citation names. They are
meant to be the same, and nothing enforced it. On 2026-12-31 a row kept citing keyhawk
`f12469b` after the pin moved to `5385e16`; the record at `f12469b` stated `0` and the record
at the pin stated `1`, so the hub printed a number citing a file that said something else.
The move had printed the leftover - "LEFT BEHIND Findings that are not secrets" - and the
transcript was the only place that said so, which is not a place a check can read.

So this is the guard for it. A citation behind the pin is named with the tool, the figure,
the commit it cites, the commit the pin points at and what the pinned copy states, so the
reader can decide re-measure or re-cite without going to look. Re-citing by hand is how a
true citation becomes a false one; this guard does not re-cite anything.

    0  every citation is at its tool's pin
    1  a citation is behind the pin, or ahead of it, and nothing accounts for it
    3  cannot decide: figures.json cannot be read

The pinned copy is read from the clones under SOCSUITE_REPOS when they are there, because
"what the newer record states" is the whole useful half of the message. Without them the
guard still fails the behind-the-pin citation and says it could not read the record.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIGURES = os.path.join(ROOT, "figures.json")
REPOS = os.environ.get("SOCSUITE_REPOS") or os.path.dirname(ROOT)


def clone(repo: str) -> str:
    return os.path.join(REPOS, repo.split("/")[-1])


def is_ancestor(path: str, old: str, new: str) -> bool | None:
    """Is `old` behind `new`? None when the clone cannot answer."""
    if not os.path.isdir(path):
        return None
    run = subprocess.run(["git", "-C", path, "merge-base", "--is-ancestor", old, new])
    if run.returncode == 0:
        return True
    if run.returncode == 1:
        return False
    return None


def states_at(path: str, commit: str, rel: str, name: str) -> str:
    """What the file at that commit says for this figure, or "" when it cannot be read."""
    if not os.path.isdir(path):
        return ""
    run = subprocess.run(["git", "-C", path, "show", "%s:%s" % (commit, rel)],
                         capture_output=True, text=True)
    if run.returncode != 0:
        return ""
    try:
        data = json.loads(run.stdout)
    except ValueError:
        return ""
    stack = [data]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            if node.get("name") == name and "value" in node:
                return str(node["value"])
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
    return ""


def main() -> int:
    try:
        with open(FIGURES, encoding="utf-8") as handle:
            tools = json.load(handle)["tools"]
    except (OSError, ValueError, KeyError) as exc:
        print("cannot decide: figures.json could not be read (%s)" % type(exc).__name__)
        return 3

    problems = 0
    for tool, spec in tools.items():
        pin = (spec.get("source") or {}).get("commit", "")
        if not pin:
            continue
        path = clone((spec.get("source") or {}).get("repo", ""))
        for figure in spec.get("jsonld") or []:
            for source in figure.get("sources") or []:
                cited = source.get("commit", "")
                if not cited or cited == pin or pin.startswith(cited) or cited.startswith(pin):
                    continue
                problems += 1
                behind = is_ancestor(path, cited, pin)
                where = ("behind" if behind else "ahead of" if behind is False
                         else "not comparable with")
                said = states_at(path, pin, source.get("path", ""), figure["name"])
                print("FAIL %s %r cites %s, %s the pin %s; the record at the pin %s"
                      % (tool, figure["name"], cited[:7], where, pin[:7],
                         ("states %r" % said) if said else
                         "could not be read here (no clone, or the file is not JSON)"))
    if problems:
        print("%d citation(s) do not name the commit their tool is pinned at" % problems)
        return 1
    # The half of this guard that reads the records at the pins needs the clones, and a
    # directory that exists and is empty looks exactly like a correct one to a check that only
    # counts what it found. On 2027-01-01 land.json pointed SOCSUITE_REPOS at a directory with
    # no clone in it and this line printed a whole-guard claim over a half-run guard. The claim
    # now says which half it is.
    readable = [tool for tool, spec in tools.items()
                if os.path.isdir(clone((spec.get("source") or {}).get("repo", "")))]
    if readable:
        print("every citation names the commit its tool is pinned at")
    else:
        print("every citation names the commit its tool is pinned at, but no clone of any tool "
              "was read under %s, so what the records at the pins state was not compared" % REPOS)
    return 0


if __name__ == "__main__":
    sys.exit(main())
