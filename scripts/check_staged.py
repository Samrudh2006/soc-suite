#!/usr/bin/env python3
"""Fail when a commit intends to change a file that git will not actually stage.

The trap this exists for, seen twice tonight in two different repositories: after a sandbox
restart a restored file keeps an older mtime, so git's stat cache calls it unchanged. `git add`
skips it silently, `git status` reports a clean tree, and the commit ships without the edit. One
lane pushed a page still carrying yesterday's measurement stamp that way; another had `git add`
skip `index.html` because the edit happened to be the same byte length.

    python3 scripts/check_staged.py --intends docs.html figures.json
    python3 scripts/check_staged.py --intends-all      # every file the generators touched

It fails when a file the commit intends to change has the same blob hash as HEAD, and when a
file that differs from HEAD is not staged. Nothing here guesses: a file is either staged with a
different blob or it is not, and `git hash-object` reads the working tree rather than the index.

Run it before `git commit`, not after. `touch` the files first if it reports a skip - the touch
is what makes git look at them again.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = ROOT


def git(*args: str) -> str:
    result = subprocess.run(["git", "-C", REPO] + list(args), capture_output=True, text=True)
    if result.returncode != 0:
        raise SystemExit("git %s failed: %s" % (" ".join(args), result.stderr.strip()))
    return result.stdout.strip()


def blob(path: str) -> str:
    return git("hash-object", path)


def at_head(path: str) -> str | None:
    result = subprocess.run(["git", "-C", REPO, "rev-parse", "--verify", "--quiet",
                             "HEAD:%s" % path], capture_output=True, text=True)
    return result.stdout.strip() if result.returncode == 0 else None


def staged(path: str) -> bool:
    """Is this path's index entry different from HEAD's?"""
    listed = git("diff", "--cached", "--name-only")
    return path in listed.splitlines()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--intends", nargs="*", default=[],
                    help="files the commit says it changes")
    ap.add_argument("--intends-all", action="store_true",
                    help="every path that differs from HEAD in the working tree")
    ap.add_argument("--root", default=ROOT, help="the repository to check (a test uses a temp one)")
    args = ap.parse_args(argv)
    global REPO
    REPO = args.root

    intended = list(args.intends)
    if args.intends_all:
        # Everything a commit would carry, staged or not. `git diff --name-only` is the wrong
        # base: once the work is staged it is empty, so a pre-commit hook built on it compares
        # nothing and passes. That bug was in the shipped version of this file.
        changed = git("diff", "HEAD", "--name-only").splitlines()
        intended.extend(p for p in changed if p not in intended)
    if not intended and not args.intends_all:
        # Bare invocation happens in the repo-wide check sweep, where there is no commit to
        # check. Rather than reporting nothing to do (the "0 checks, ok" failure mode), compare
        # every tracked file against its index blob, which is never zero files of work.
        tracked = git("ls-files").splitlines()
        if not tracked:
            print("STAGING: examined no files at all - this is not a pass", file=sys.stderr)
            return 1
        skipped = []
        for path in tracked:
            staged_blob = git("ls-files", "-s", "--", path).split()[1]
            if blob(path) != staged_blob:
                skipped.append(path)
        for path in skipped[:20]:
            print("STAGING: %s differs from the index; a commit now would not include it" % path,
                  file=sys.stderr)
        if skipped:
            print("STAGING: %d of %d tracked file(s) differ from the index"
                  % (len(skipped), len(tracked)), file=sys.stderr)
            return 1
        print("%d tracked file(s) examined, each identical to its index blob" % len(tracked))
        return 0
    if not intended:
        # --intends-all with an empty list: the tree is identical to HEAD, so there is nothing to
        # commit. Say so and fail, because a hook that passes here is a hook that never ran.
        print("STAGING: --intends-all named no files: the tree matches HEAD, so there is nothing "
              "to check and nothing to commit", file=sys.stderr)
        return 1

    # core.checkStat=false is the setting that makes this environment dangerous: git stops
    # comparing file sizes when it looks at the stat cache, so a same-size edit is invisible to
    # `git add` and `git status` reports the tree clean. Name the setting rather than only the
    # symptom, so a reader knows which edits are at risk.
    stat_check = subprocess.run(["git", "-C", REPO, "config", "--get", "core.checkStat"],
                                capture_output=True, text=True).stdout.strip()
    if stat_check.lower() == "false":
        print("note  core.checkStat=false in this repository: a same-size edit is invisible to "
              "git add and git status reports the tree clean. Blob hashes below are the evidence, "
              "not the status output. To stage a file git skipped, "
              "git update-index --cacheinfo 100644,$(git hash-object FILE),FILE")
    else:
        print("note  core.checkStat is %s here; blob hashes below are the evidence either way, "
              "never the status output" % (stat_check or "unset (git's default)"))

    problems = []
    for path in intended:
        full = os.path.join(REPO, path)
        if not os.path.exists(full):
            problems.append("%s does not exist in the working tree" % path)
            continue
        head = at_head(path)
        working = blob(path)
        if head is None:
            # A new file has no HEAD blob to differ from; it is either staged or it is not.
            if not staged(path):
                problems.append("%s is new and not staged" % path)
            continue
        elif working == head:
            problems.append(
                "%s is byte-identical to HEAD, so the commit cannot change it - if you edited "
                "it, git's stat cache skipped it: run touch %s and stage it again" % (path, path))
            continue
        if not staged(path):
            problems.append("%s differs from HEAD but is not staged" % path)

    if problems:
        for problem in problems:
            print("STAGING: " + problem, file=sys.stderr)
        return 1
    print("%d file(s) intended, each staged with a different blob than HEAD" % len(intended))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
