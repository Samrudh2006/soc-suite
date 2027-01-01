#!/usr/bin/env python3
"""Refuse a commit that changes more file modes than file contents.

chainfish, 2027-01-01: it copied its tree into a filesystem that does not hold the exec bit, and
its first commit flipped 222 files to 755. Nothing in the log said so - the commit message was one
line - and the diff was enormous. It was caught before the push, reset, the modes restored from
HEAD, `core.fileMode=false` set in that clone, and 15 files committed instead of 222.

The shape of that accident is a ratio, not a number: a real commit that needs an exec bit sets it
on a file or two and changes content on many; a tree that lost its modes changes mode on hundreds
and content on none. So the test is whether the files whose mode moved outnumber the files whose
bytes moved, and the count of both is printed either way.

    python3 scripts/check_mode_churn.py            # the index against HEAD
    python3 scripts/check_mode_churn.py --limit 5  # how many paths to name

Run it before `git commit`, like check_staged.py. In a fresh checkout nothing is staged, so there
is nothing to compare and it says so - that is why it is not a CI gate.

    0  the commit changes at least as many contents as modes
    1  it changes more modes than contents, and this names the paths
    3  there is no git checkout or no HEAD here, so nothing was compared
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def git(*args: str):
    return subprocess.run(["git", "-C", ROOT] + list(args), capture_output=True, text=True)


def entries(rev: str) -> dict:
    """{path: (mode, sha)} for a revision, or for the index when rev is None."""
    out = git("ls-files", "-s") if rev is None else git("ls-tree", "-r", rev)
    if out.returncode != 0:
        return {}
    found = {}
    for line in out.stdout.splitlines():
        if not line.strip():
            continue
        meta, _, path = line.partition("\t")
        parts = meta.split()
        if len(parts) < 3:
            continue
        # ls-files -s prints "<mode> <sha> <stage>", ls-tree prints "<mode> <type> <sha>": the sha
        # is the second field in the index and the third in a tree. Taking the last field of the
        # index line read the stage number, so every file compared unequal and a clean tree looked
        # like 215 content changes - found on the first run, which is what a count is for.
        mode, sha = parts[0], parts[1] if rev is None else parts[2]
        found[path] = (mode, sha)
    return found


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--limit", type=int, default=8, help="how many paths to name")
    args = parser.parse_args(argv)

    if git("rev-parse", "--verify", "HEAD").returncode != 0:
        print("CANNOT CHECK: this is not a git checkout with a HEAD, so nothing was compared",
              file=sys.stderr)
        return 3

    index = entries(None)
    head = entries("HEAD")
    if not index and not head:
        print("CANNOT CHECK: neither the index nor HEAD lists a file, so nothing was compared",
              file=sys.stderr)
        return 3

    mode_changed, content_changed = [], []
    for path in sorted(set(index) & set(head)):
        mode_now, sha_now = index[path]
        mode_then, sha_then = head[path]
        if mode_now != mode_then:
            mode_changed.append("%s %s -> %s" % (path, mode_then, mode_now))
        if sha_now != sha_then:
            content_changed.append(path)
    for path in sorted(set(index) - set(head)):
        content_changed.append(path)
    for path in sorted(set(head) - set(index)):
        content_changed.append(path)

    print("mode churn: %d file(s) change mode, %d change content"
          % (len(mode_changed), len(content_changed)))
    if len(mode_changed) > len(content_changed):
        for line in mode_changed[:args.limit]:
            print("  " + line, file=sys.stderr)
        print("MODE CHURN: this commit moves the mode of more files than it changes the content of. "
              "A tree copied into a filesystem that cannot hold the exec bit does exactly this: "
              "restore the modes from HEAD (git checkout -- .), set core.fileMode false in this "
              "clone, and stage again", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
