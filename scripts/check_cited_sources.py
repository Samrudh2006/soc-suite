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
import os
import re
import subprocess
import sys

PAGES = ("docs/index.html", "index.html", "README.md", "docs/METHOD.md",
         "docs/MEASUREMENTS.md", "bench/RESULTS.md")
PATH = re.compile(r"(?<![\w/])((?:[\w.-]+/){1,3}[\w.-]+\.(?:json|jsonl|csv))(?!\w)")
RESULTISH = ("result", "measure", "bench", "eval")

# Intermediates the docs tell a reader to generate (a scoring cache, a sweep
# output). They are cited as the input to a command, not as the source of a
# published figure, so being untracked is correct for them.
GENERATED = ("eval/results/scores.jsonl", "bench/data/sweep.jsonl", "bench/data/sweep.json")


def tracked(root: str, path: str) -> bool:
    return subprocess.run(["git", "ls-files", "--error-unmatch", path],
                          cwd=root, capture_output=True).returncode == 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=".")
    args = ap.parse_args()
    root = os.path.abspath(args.root)

    cited: dict[str, list[str]] = {}
    for rel in PAGES:
        fp = os.path.join(root, rel)
        if not os.path.exists(fp):
            continue
        for line_no, line in enumerate(open(fp, encoding="utf-8", errors="ignore"), 1):
            for m in PATH.findall(line):
                if any(k in m.lower() for k in RESULTISH):
                    cited.setdefault(m, []).append(f"{rel}:{line_no}")

    missing = {p: where for p, where in cited.items()
               if p not in GENERATED and not tracked(root, p)}
    for p, where in sorted(missing.items()):
        state = "present but untracked" if os.path.exists(os.path.join(root, p)) else "absent"
        print(f"FAIL {p} is cited at {', '.join(where[:3])} and is {state}")
    if missing:
        print(f"{len(missing)} of {len(cited)} cited result paths are not in the repository")
        return 1
    print(f"every cited result path is tracked ({len(cited)} paths)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
