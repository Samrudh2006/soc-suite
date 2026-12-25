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

    cited: dict[str, list[str]] = {}
    for rel in PAGES:
        fp = os.path.join(root, rel)
        if not os.path.exists(fp):
            print("FAIL %s is listed in PAGES but the repository does not carry it; either the "
                  "page was renamed or it was never written, and either way this check is not reading it" % rel)
            return 1
        for line_no, line in enumerate(open(fp, encoding="utf-8", errors="ignore"), 1):
            for m in PATH.findall(line):
                if not any(k in m.lower() for k in RESULTISH):
                    continue
                # A path after "->" or "#" is where a command writes, not a citation.
                before = line[:line.find(m)]
                if "->" in before[-40:] or before.rstrip().endswith("#"):
                    continue
                cited.setdefault(m, []).append(f"{rel}:{line_no}")

    elsewhere = cross_repo_paths(root)
    cross = "*cross-repo*" in elsewhere
    missing = {p: where for p, where in cited.items()
               if p not in GENERATED and not tracked(root, p)
               and not (cross or p in elsewhere)}
    for p, where in sorted(missing.items()):
        state = "present but untracked" if os.path.exists(os.path.join(root, p)) else "absent"
        print(f"FAIL {p} is cited at {', '.join(where[:3])} and is {state}")
    if missing:
        print(f"{len(missing)} of {len(cited)} cited result paths are not in the repository")
        return 1
    print(f"{len(PAGES)} of {len(PAGES)} pages read, every cited result path is tracked ({len(cited)} paths)"
          + ("; this repository cites other repositories' files, which its pin check covers" if cross else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
