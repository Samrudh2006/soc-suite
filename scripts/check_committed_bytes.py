#!/usr/bin/env python3
"""Fail when what is committed is not what is on disk, and name a file that is only zero bytes.

On 2 January 1.1.491 was pushed with a `build.json` that was 2671 zero bytes - the right length, the
right name, in the right place, holding no JSON at all. The working tree held the real record, of exactly
the same length, so git's stat cache called the file unchanged and `git add -A` kept the empty blob. Every
local check passed, because a local check reads the file on disk; CI read the commit and eight of fifteen
legs went red on one exception, `JSONDecodeError: Expecting value: line 1 column 1`.

So the check before a push is the blob, not the file: a local green reads the worktree, CI reads the commit.

Two findings, kept apart because they mean different things and the next step is different:

    <path> holds N zero bytes: a write that never landed
    <path> differs from the index: an edit that never got committed

The first is a writer that allocated the file and died before the data reached it - the bytes have to be
regenerated. The second is a file that was edited after it was staged, or an index entry git will not
revisit - the edit has to be staged. A run that reported both as "differs from the index" would send the
reader looking for an edit that was never made.

    python3 scripts/check_committed_bytes.py            # every tracked file
    python3 scripts/check_committed_bytes.py --quiet     # the pass line only

It compares `git ls-files -s` (the blob the commit would carry) with `git hash-object` of each path (the
bytes on disk), so it reads the index rather than trusting `git status`, which is the thing that was wrong.

A file of zero bytes is recognised by its hash, not by opening it: the digest of a blob that is N zero bytes
is a fact about N, so the index blob and the worktree hash are each compared with it and the answer costs a
`stat` and some hashing rather than a read of every tracked file. That is the difference between 12.2s and
under a second on this mount, and a guard that costs a gate 24 seconds is a guard people skip.
It says it cannot decide - exit 3 - where git is absent or the directory is not a working tree, because a
guard that cannot read the index has not found the tree clean.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# A blob of this many zero bytes has one digest, and it is the same digest whether the bytes are in the
# index, in the working tree, or nowhere at all. Cached by length because a sweep asks about the same few
# lengths over and over.
_NUL_DIGESTS: dict[tuple[str, int], str] = {}


def git(*args: str, root: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", root, "-c", "core.quotePath=false"] + list(args),
                          capture_output=True, text=True)


def tracked(root: str) -> list[str]:
    listed = git("ls-files", "-z", root=root)
    if listed.returncode != 0:
        raise SystemExit("committed bytes: git ls-files failed: %s" % listed.stderr.strip())
    return [name for name in listed.stdout.split("\0") if name]


def index_blobs(root: str) -> dict[str, str]:
    """The blob each tracked path would carry in a commit, straight from the index."""
    listed = git("ls-files", "-s", "-z", root=root)
    if listed.returncode != 0:
        raise SystemExit("committed bytes: git ls-files -s failed: %s" % listed.stderr.strip())
    blobs = {}
    for record in listed.stdout.split("\0"):
        if not record:
            continue
        meta, _, path = record.partition("\t")
        fields = meta.split()
        if len(fields) < 2:
            continue
        blobs[path] = fields[1]
    return blobs


def worktree_hashes(root: str, paths: list[str]) -> dict[str, str]:
    """`git hash-object` for every path, in one call, read from the bytes on disk."""
    if not paths:
        return {}
    hashed = subprocess.run(["git", "-C", root, "hash-object", "--stdin-paths"],
                            input="\n".join(paths) + "\n", capture_output=True, text=True)
    if hashed.returncode != 0:
        raise SystemExit("committed bytes: git hash-object failed: %s" % hashed.stderr.strip())
    return dict(zip(paths, hashed.stdout.split()))


def object_format(root: str) -> str:
    """The hash this repository names objects with - sha1 unless it was made otherwise."""
    named = git("rev-parse", "--show-object-format", root=root)
    value = named.stdout.strip()
    return value if named.returncode == 0 and value in ("sha1", "sha256") else "sha1"


def nul_blob_sha(size: int, algorithm: str = "sha1") -> str:
    """The object name of a blob holding `size` zero bytes, computed without holding them."""
    key = (algorithm, size)
    known = _NUL_DIGESTS.get(key)
    if known is not None:
        return known
    digest = hashlib.new(algorithm)
    digest.update(b"blob %d\0" % size)
    chunk = b"\0" * 65536
    left = size
    while left > 0:
        take = min(left, len(chunk))
        digest.update(chunk[:take])
        left -= take
    _NUL_DIGESTS[key] = digest.hexdigest()
    return _NUL_DIGESTS[key]


def check(root: str, quiet: bool = False) -> int:
    inside = git("rev-parse", "--is-inside-work-tree", root=root)
    if inside.returncode != 0 or inside.stdout.strip() != "true":
        print("committed bytes: cannot decide - %s is not a git working tree, so there is no index to "
              "compare the files against" % root, file=sys.stderr)
        return 3

    paths = tracked(root)
    if not paths:
        print("committed bytes: cannot decide - git named no tracked paths under %s" % root, file=sys.stderr)
        return 3

    blobs = index_blobs(root)
    present = [name for name in paths if os.path.exists(os.path.join(root, name))]
    here = set(present)
    gone = [name for name in paths if name not in here]
    hashes = worktree_hashes(root, present)

    algorithm = object_format(root)
    unwritten = []
    stale = []
    for name in present:
        size = os.path.getsize(os.path.join(root, name))
        zeros = nul_blob_sha(size, algorithm)
        want = blobs.get(name)
        got = hashes.get(name)
        if size and got == zeros:
            # An empty file is legitimately empty and hashes like one; a file of N zero bytes has been
            # allocated and never written. Only the second is a finding.
            unwritten.append((name, size))
            continue
        if want is None:
            stale.append((name, "it is tracked but the index has no blob for it"))
        elif got != want:
            if size and want == zeros:
                stale.append((name, "the committed blob is %d zero bytes: a write that never landed"
                              % size))
            else:
                stale.append((name, "an edit that never got committed"))

    problems = []
    for name, size in unwritten:
        problems.append("%s holds %d zero bytes on disk: a write that never landed, so the bytes have to "
                        "be regenerated rather than staged" % (name, size))
    for name, why in stale:
        problems.append("%s differs from the index - %s" % (name, why))
    for name in gone:
        problems.append("%s is tracked but not in the working tree: a deletion that was never staged"
                        % name)

    for problem in problems:
        print("COMMITTED BYTES: " + problem, file=sys.stderr)
    if problems:
        print("COMMITTED BYTES: %d problem(s) across %d tracked file(s); what a commit would carry is not "
              "what is on disk, and CI reads the commit" % (len(problems), len(paths)), file=sys.stderr)
        return 1

    if not quiet:
        # The repository is named in the pass line. A guard that resolves its own root can be run
        # from somewhere else and report a green about the wrong repository - it happened while
        # porting this one - and a green that names the path makes that mistake visible instead of
        # reassuring.
        print("committed bytes: %d tracked file(s) in %s, every index blob is the bytes on disk, and "
              "no tracked file is zero bytes" % (len(paths), ROOT))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=ROOT, help="the working tree to check (default: this repository)")
    parser.add_argument("--quiet", action="store_true", help="print the pass line only")
    args = parser.parse_args(argv)
    return check(os.path.abspath(args.root), quiet=args.quiet)


if __name__ == "__main__":
    raise SystemExit(main())
