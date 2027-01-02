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

Fixes in this copy, each one found in a real repository after the previous copy shipped:

1. A staged deletion failed. A path HEAD has, the index has dropped and the working tree no
   longer carries is a normal commit deleting a file; the old code reported "does not exist in
   the working tree" and made every deletion impossible to commit through the hook.
2. Bare mode raised IndexError on a path staged for deletion, because `git ls-files -s -- <path>`
   prints nothing for it and `.split()[1]` was unguarded. It is now reported, not crashed on.
3. git quotes non-ASCII paths by default, so a name with an accent came back quoted, never
   matched the index, and the sweep failed on it forever looking like a real finding. Every git
   call here reads with core.quotePath=false.
4. Bare mode called `git hash-object` on a path deleted from the working tree but not staged,
   which raises. That state is now named.
5. `--intends-all` built its list from `git diff HEAD --name-only`, which by definition cannot
   name a file HEAD does not have. A brand-new file left untracked was therefore invisible: with
   one staged edit beside it the check printed "1 file(s) intended, each staged" and exited 0
   while `git status --porcelain` reported `?? new_module.py`. Measured 2026-12-31 in a scratch
   repository with exactly that state. The list now also asks git for the untracked set
   (`git ls-files --others --exclude-standard`), because a check that derives everything from a
   diff against HEAD shares the writer's assumption that the file set is the set HEAD knows.

The pass line counts what it examined and names any deletion, so a deletion is visible rather
than silent.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cannot_decide  # noqa: E402  the third outcome: a guard that could not look

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = ROOT


def _run(argv: list) -> subprocess.CompletedProcess:
    """subprocess.run, with a missing git reported as cannot-decide rather than a crash.

    "The instrument is missing" has two shapes: the repository is not one, and the tool is not
    installed. Only the first was handled here, so a machine with no git on PATH made this guard
    exit 1 - a fault that is not there - while looking complete. keyhawk's own
    tests/test_cannot_decide.py runs every guard with git off PATH and is what found it; the same
    hole was in sakshi's copy, because the copy is how the hole travelled.
    """
    try:
        return subprocess.run(argv, capture_output=True, encoding="utf-8", errors="replace")
    except FileNotFoundError:
        raise SystemExit(cannot_decide.cannot_check(
            "git is not on PATH", "the command could not be started at all",
            "Install git, or run this guard where git is available: the index it compares is git's."))


def git(*args: str) -> str:
    result = _run(["git", "-C", REPO, "-c", "core.quotePath=false"] + list(args))
    if result.returncode != 0:
        why = result.stderr.strip()
        if "not a git repository" in why:
            # Measured 2027-01-02 by bench/sweep_instruments.py: with .git removed this guard exited
            # 1, which reports a fault that is not there. No index is an instrument, not a finding.
            raise SystemExit(cannot_decide.cannot_check(
                "this tree has no git index to read", why,
                "Run it in a clone with its history: `git fetch --unshallow` if it is shallow, or "
                "clone the repository again."))
        raise SystemExit("git %s failed: %s" % (" ".join(args), why))
    return result.stdout.strip()


def blob(path: str) -> str:
    return git("hash-object", path)


def ls_files_z(*args: str) -> list:
    """`git ls-files` split on NUL, so a path holding a newline survives intact.

    The line-based output quotes such a name - `"odd\\nname.txt"` - and every later comparison
    against the real name then fails, which reports a tracked file as deleted from the working tree.
    Measured 2027-01-02 in a scratch repository with one newline in one file name: the sweep called
    that file deleted and exited 1. NUL is the only separator a path cannot contain.
    """
    out = git(*(list(args) + ["-z"]))
    return [chunk for chunk in out.split("\0") if chunk]


def index_blobs() -> dict:
    """path -> index blob sha for the whole index, from one `git ls-files -s -z`.

    Measured 2027-01-02: asking this question one path at a time cost a git process per path, and
    the bare sweep over 299 tracked files spent 2.41 s in 599 processes. The whole index is one
    call and 5 ms, and it answers the same question for every path at once.
    """
    mapping = {}
    for record in ls_files_z("ls-files", "-s"):
        meta, _, path = record.partition("\t")
        parts = meta.split()
        if len(parts) >= 2 and path:
            mapping[path] = parts[1]
    return mapping


def worktree_blobs(paths: list) -> tuple:
    """path -> working-tree blob sha for every path, in one call, with a named fallback.

    `git hash-object --stdin-paths` reads one path per line and hashes them all in one process:
    299 paths in 146 ms against 1.2 s for the same 299 calls made separately. It cannot express a
    path containing a newline, because the input format is line-based, so a batch that comes back
    with a different number of hashes than it was given is not trusted: every path is then hashed
    the old way, one call each, and the fallback is printed rather than left silent. A path this
    function could not hash at all would be a path the sweep quietly skipped, which is the defect
    this guard exists to catch.
    """
    batchable = [p for p in paths if "\n" not in p]
    awkward = [p for p in paths if "\n" in p]
    mapping = {}
    why = ""
    if batchable:
        result = subprocess.run(["git", "-C", REPO, "-c", "core.quotePath=false",
                                 "hash-object", "--stdin-paths"],
                                input="\n".join(batchable) + "\n",
                                capture_output=True, encoding="utf-8", errors="replace")
        hashes = result.stdout.splitlines()
        if result.returncode == 0 and len(hashes) == len(batchable):
            mapping.update(dict(zip(batchable, hashes)))
        else:
            why = (result.stderr.strip() or "it returned %d hash(es) for %d path(s)"
                   % (len(hashes), len(batchable)))
            awkward = paths
            mapping = {}
    if awkward:
        for path in awkward:
            mapping[path] = blob(path)
        if not why:
            why = "%d path(s) hold a newline, which the line-based input cannot carry" % len(awkward)
    return mapping, why


def has_head() -> bool:
    """False in a repository whose first commit has not been made yet.

    `git diff HEAD` fails there, and that state is correct rather than a finding - it is how every
    new repository starts. This helper was in soc-suite's copy and was lost when sakshi's batched
    version was carried in, which turned a fresh repository into a crash; the test named
    test_a_repository_with_no_commits_yet_is_not_a_finding is what caught it.
    """
    result = _run(["git", "-C", REPO, "rev-parse", "--verify", "--quiet", "HEAD"])
    return result.returncode == 0


def at_head(path: str) -> str | None:
    result = subprocess.run(["git", "-C", REPO, "-c", "core.quotePath=false",
                             "rev-parse", "--verify", "--quiet", "HEAD:%s" % path],
                            capture_output=True, encoding="utf-8", errors="replace")
    return result.stdout.strip() if result.returncode == 0 else None


def staged(path: str) -> bool:
    """Is this path's index entry different from HEAD's?"""
    listed = git("diff", "--cached", "--name-only")
    return path in listed.splitlines()


def in_index(path: str) -> bool:
    """Does the index hold an entry for this path at all?

    A path staged for deletion has no index entry, so `git ls-files -s -- <path>` prints nothing
    and the naive `.split()[1]` raises IndexError instead of reporting a verdict.
    """
    listed = git("ls-files", "-s", "--", path)
    return bool(listed.strip())


def mode_at_head(path: str) -> str | None:
    out = git("ls-tree", "HEAD", "--", path).split()
    return out[0] if len(out) >= 1 and out[0] in ("100644", "100755", "120000") else None


def mode_in_index(path: str) -> str | None:
    out = git("ls-files", "-s", "--", path).split()
    return out[0] if len(out) >= 1 and out[0] in ("100644", "100755", "120000") else None


def mode_worktree(path: str) -> str:
    full = os.path.join(REPO, path)
    return "100755" if os.access(full, os.X_OK) else "100644"


def staged_deletion(path: str) -> bool:
    """A file HEAD has, the index has dropped, and the working tree no longer carries.

    That is a commit deleting a file, which is a normal commit. Failing it made every
    deletion impossible to commit through the hook.
    """
    return at_head(path) is not None and not in_index(path) and not os.path.exists(
        os.path.join(REPO, path))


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
        if has_head():
            changed = git("diff", "HEAD", "--name-only").splitlines()
        else:
            # No HEAD to diff against: the staged paths are the commit, which is what a fresh
            # repository has. Asking git for the diff here fails with "ambiguous argument 'HEAD'",
            # and a guard that crashes on a new repository reports a fault that is not there.
            changed = git("ls-files").splitlines()
        # `git diff HEAD` names files HEAD has. A new file is in neither side of that diff, so it
        # is asked for separately; deriving the set from the diff alone is how a new module ships
        # without ever being looked at. --exclude-standard keeps ignored scratch out of the list.
        untracked = git("ls-files", "--others", "--exclude-standard").splitlines()
        intended.extend(p for p in changed + untracked if p not in intended)
    if not intended and not args.intends_all:
        # Bare invocation happens in the repo-wide check sweep, where there is no commit to
        # check. Rather than reporting nothing to do (the "0 checks, ok" failure mode), compare
        # every tracked file against its index blob, which is never zero files of work.
        tracked = ls_files_z("ls-files")
        if not tracked:
            print("STAGING: examined no files at all - this is not a pass", file=sys.stderr)
            return 1
        skipped = []
        unreadable = []
        missing = []
        index = index_blobs()
        present = [p for p in tracked if os.path.exists(os.path.join(REPO, p))]
        hashes, fell_back = worktree_blobs(present)
        if fell_back:
            print("note  the batched hash-object was not usable (%s), so every path was hashed "
                  "one at a time: the answer is the same and this run is slower" % fell_back)
        for path in tracked:
            entry = index.get(path)
            if not entry:
                # No index entry for a path ls-files just named: report it, never crash on it.
                unreadable.append(path)
                continue
            if path not in hashes:
                # In the index but gone from the working tree and not staged as a deletion:
                # hashing it would raise, so name the state instead of crashing on it.
                missing.append(path)
                continue
            if hashes[path] != entry:
                skipped.append(path)
        for path in unreadable[:20]:
            print("STAGING: %s is tracked but has no readable index entry" % path,
                  file=sys.stderr)
        if unreadable:
            print("STAGING: %d of %d tracked file(s) have no index entry"
                  % (len(unreadable), len(tracked)), file=sys.stderr)
            return 1
        for path in missing[:20]:
            print("STAGING: %s is deleted from the working tree and not staged as a deletion"
                  % path, file=sys.stderr)
        if missing:
            print("STAGING: %d of %d tracked file(s) deleted and not staged"
                  % (len(missing), len(tracked)), file=sys.stderr)
            return 1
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
        # --intends-all with an empty list: the tree is identical to HEAD and holds no untracked
        # file, so there is nothing to commit and nothing to check. That is a true statement about
        # a clean tree, not a fault: a guard that is red on a clean tree is one people learn to
        # ignore, which is the same failure as a gate red for a known reason on every push. The
        # refusal stays where it belongs - files named and a file in the tree but not in HEAD.
        print("nothing staged, nothing to check: the tree matches HEAD and holds no untracked file")
        return 0

    # core.checkStat=false is the setting that makes this environment dangerous: git stops
    # comparing file sizes when it looks at the stat cache, so a same-size edit is invisible to
    # `git add` and `git status` reports the tree clean. Name the setting rather than only the
    # symptom, so a reader knows which edits are at risk.
    stat_check = subprocess.run(["git", "-C", REPO, "config", "--get", "core.checkStat"],
                                capture_output=True, encoding="utf-8", errors="replace").stdout.strip()
    if stat_check.lower() == "false":
        print("note  core.checkStat=false in this repository: a same-size edit is invisible to "
              "git add and git status reports the tree clean. Blob hashes below are the evidence, "
              "not the status output. To stage a file git skipped, "
              "git update-index --cacheinfo 100644,$(git hash-object FILE),FILE")
    else:
        print("note  core.checkStat is %s here; blob hashes below are the evidence either way, "
              "never the status output" % (stat_check or "unset (git's default)"))

    problems = []
    deletions = []
    # The index's blobs, read once: `git diff --cached --name-only` answers "which paths does the
    # staged diff name", and a path named only for a mode change is in that list while its content
    # edit is not staged. Measured 2027-01-02: a file with a staged chmod and an unstaged content
    # edit printed "1 file(s) intended, each staged" and exited 0. The comparison that sees it is
    # the index blob against the worktree blob, which is what this map is for.
    index = index_blobs()
    for path in intended:
        full = os.path.join(REPO, path)
        if not os.path.exists(full):
            if staged_deletion(path):
                deletions.append(path)
                continue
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
            # A chmod keeps the blob identical, so a mode-only change is invisible to a hash
            # comparison. Compare the mode too, or the guard blocks a commit that only sets a
            # file executable - which is exactly how a hook arrives non-executable.
            head_mode = mode_at_head(path)
            work_mode = mode_worktree(path)
            if head_mode and work_mode != head_mode:
                if mode_in_index(path) != work_mode:
                    problems.append(
                        "%s changed mode only (%s -> %s) and that mode is not staged"
                        % (path, head_mode, work_mode))
                continue
            problems.append(
                "%s is byte-identical to HEAD, so the commit cannot change it - if you edited "
                "it, git's stat cache skipped it: run touch %s and stage it again" % (path, path))
            continue
        if index.get(path) != working:
            problems.append("%s differs from the index - its content is not staged (the index "
                            "holds %s, the working tree has %s)"
                            % (path, (index.get(path) or "no entry")[:12], working[:12]))

    if problems:
        for problem in problems:
            print("STAGING: " + problem, file=sys.stderr)
        return 1
    note = ""
    if deletions:
        note = ", %d staged deletion(s): %s" % (len(deletions), ", ".join(deletions[:5]))
    print("%d file(s) intended, each staged with a different blob or mode than HEAD%s"
          % (len(intended), note))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
