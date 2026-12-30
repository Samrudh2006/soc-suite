#!/usr/bin/env python3
"""Every result-shaped path a page cites must be tracked by git.

A page can state a number and cite the file that produced it, and the citation is
worth nothing if the file is not in the repository: a reader who clones cannot
reach it. This walks a checkout, collects the result-shaped paths its pages and
docs cite, and fails on any the repository does not track.

    python scripts/check_cited_sources.py [--root .]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys

PAGES = ("index.html",
         "README.md")
PATH = re.compile(r"(?<![\w/])((?:[\w.-]+/){1,3}[\w.-]+\.(?:json|jsonl|csv))(?!\w)")
RESULTISH = ("result", "measure", "bench", "eval")

# Intermediates the docs tell a reader to generate (a scoring cache, a sweep
# output). They are cited as the input to a command, not as the source of a
# published figure, so being untracked is correct for them.
GENERATED = ("eval/results/scores.jsonl", "bench/data/sweep.jsonl", "bench/data/sweep.json")


def tracked(root: str, path: str) -> bool:
    return subprocess.run(["git", "ls-files", "--error-unmatch", path],
                          cwd=root, capture_output=True).returncode == 0


def cross_repo_paths(root: str) -> set[str]:
    """Paths this repository cites as belonging to another repository.

    A hub that points at each tool's own results file is doing the right thing; the
    file lives in the tool's repo, not here, so it is not this repo's to carry.
    """
    figures = os.path.join(root, "figures.json")
    if not os.path.exists(figures):
        return set()
    try:
        data = json.load(open(figures, encoding="utf-8"))
    except (OSError, ValueError):
        return set()
    paths = set()
    for entry in (data.get("tools") or {}).values():
        source = entry.get("source") or {}
        if isinstance(source.get("path"), str):
            paths.add(source["path"])
    # A repository that names other repositories as the source of its figures cites
    # their files by design; those citations are covered by the pin check, not here.
    if any((e.get("source") or {}).get("repo") for e in (data.get("tools") or {}).values()):
        paths.add("*cross-repo*")
    return paths


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=".")
    args = ap.parse_args()
    root = os.path.abspath(args.root)

    # A path cited under a tool's own section of the README is that tool's file: the hub does
    # not carry any tool's results, and the section names whose they are. That is a per-path
    # rule. The rule this replaces was per page - one cross-repo citation anywhere switched the
    # whole check off - so the more the hub pointed at other repositories, the less it verified.
    tools = set()
    figures = os.path.join(root, "figures.json")
    if os.path.exists(figures):
        try:
            tools = {name.lower() for name in (json.load(open(figures, encoding="utf-8"))
                                               .get("tools") or {})}
        except (OSError, ValueError):
            tools = set()

    cited: dict[str, list[str]] = {}
    for rel in PAGES:
        fp = os.path.join(root, rel)
        if not os.path.exists(fp):
            print("FAIL %s is listed in PAGES but the repository does not carry it; either the "
                  "page was renamed or it was never written, and either way this check is not reading it" % rel)
            return 1
        with open(fp, encoding="utf-8", errors="ignore") as fh:
            text = fh.read()
        # The unit is the row, not the page and not the file: a citation belongs to a tool when
        # it sits in that tool's README section or in its row of the hub table. Both are per-path
        # exemptions. The rule this replaces was per page - one cross-repo citation anywhere in
        # the pages switched the whole check off - so the guard could be disabled by the data it
        # was checking, and the more the hub cited other repositories the less it verified.
        if rel.endswith((".html", ".htm")):
            segments = [(i, part) for i, part in enumerate(re.split(r"(?=<tr)", text))]
        else:
            segments, heading_tool = [], False
            for i, line in enumerate(text.splitlines(), 1):
                heading = re.match(r"\s*#{2,4}\s+(.+)$", line)
                if heading:
                    heading_tool = heading.group(1).strip().lower() in tools
                segments.append((i, line, heading_tool))
        for segment in segments:
            if len(segment) == 2:
                where, body = segment
                tool_owns = any(tool in body.lower() for tool in tools)
            else:
                where, body, tool_owns = segment
            for m in PATH.findall(body):
                if not any(k in m.lower() for k in RESULTISH):
                    continue
                before = body[:body.find(m)]
                if "->" in before[-40:] or before.rstrip().endswith("#"):
                    continue
                if tool_owns:
                    continue
                cited.setdefault(m, []).append("%s:%s" % (rel, where))

    elsewhere = cross_repo_paths(root)
    # The exemption is per path, not per page. It used to be `not (cross or p in elsewhere)`:
    # one cross-repo citation anywhere in the pages switched the whole check off, so the more
    # the hub pointed at other repositories the less it verified - a guard that the data it
    # checks can disable. A path that belongs to another repository is still excused; every
    # other cited path has to be tracked here.
    missing = {p: where for p, where in cited.items()
               if p not in GENERATED and not tracked(root, p) and p not in elsewhere}
    for p, where in sorted(missing.items()):
        state = "present but untracked" if os.path.exists(os.path.join(root, p)) else "absent"
        print(f"FAIL {p} is cited at {', '.join(where[:3])} and is {state}")
    if missing:
        print(f"{len(missing)} of {len(cited)} cited result paths are not in the repository")
        return 1
    print(f"{len(PAGES)} of {len(PAGES)} pages read, every cited result path is tracked ({len(cited)} paths)"
          + ("; paths cited under a tool's own section or row are that tool's files, which "
             "the pin check covers" if tools else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
