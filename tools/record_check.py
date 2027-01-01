#!/usr/bin/env python3
"""record_check.py - the fleet's one build-record check.

A page's build record is a promise a stranger can test: which commit this build came from, and the
sha256 of every file it serves. Five repositories used to carry five hand-written copies of the check
that tests it, and the same wrong rule - hash equality with the named commit's own blob - was in four
of them at once, which is why it took a message from outside to find four of them. This file is the
one copy. A repository holds this file, a `tools/record_check.json` that says where its record and its
served files are, and nothing else that implements the rule.

The record is true when four separate things hold, and each is checked separately:

  1. every listed path exists in the named commit's tree - that is what carrying it means;
  2. every listed hash matches the file on disk - that is what the site serves;
  3. the record lists exactly the files this build serves, no more and no less;
  4. the named commit is an ancestor of HEAD.

Not hash equality between the disk file and the named commit. A change committed together with its own
record can never match the commit it names, so that rule refuses the very landing the record exists
for.

Exit codes: 0 every fact holds; 1 a fact does not hold; 3 nothing could be checked, so the record is
unchecked here and not disproved. 3 is a real answer: a shallow clone cannot see the history behind
the record's commit until it is fetched, and answering 1 there is the same false red as a guard that
says the bytes differ when they do not.

    python3 tools/record_check.py                    check, using tools/record_check.json
    python3 tools/record_check.py --config path      another config
    python3 tools/record_check.py --record-only      write nothing, just check (default)
"""
from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import subprocess
import sys

VERSION = "1"

# Filled in by tools/record_check_sync.py when this file is copied into a repository. The canonical
# file carries an empty string; a copy that has drifted carries a value that no longer matches the
# canonical file's own digest, which is what tools/record_check_drift.py reports.
CANONICAL_SHA256 = ""

HERE = os.path.dirname(os.path.abspath(__file__))


def git(root, *args):
    return subprocess.run(["git", "-C", root] + list(args), capture_output=True, text=True,
                          check=True).stdout.strip()


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def served_paths(config, root):
    paths = list(config.get("served", []))
    for pattern in config.get("served_globs", []):
        for full in sorted(glob.glob(os.path.join(root, pattern))):
            paths.append(os.path.relpath(full, root))
    return paths


def commit_of(record, config):
    key = config.get("commit_key", "commit")
    return record.get(key, "")


def have_commit(root, sha):
    return subprocess.run(["git", "-C", root, "cat-file", "-e", sha + "^{commit}"],
                          capture_output=True).returncode == 0


def is_ancestor(root, sha):
    return subprocess.run(["git", "-C", root, "merge-base", "--is-ancestor", sha, "HEAD"],
                          capture_output=True).returncode == 0


def shallow(root):
    return git(root, "rev-parse", "--is-shallow-repository") == "true"


def check(config, root):
    record_path = os.path.join(root, config.get("record", "build.json"))
    if not os.path.exists(record_path):
        print("RECORD: there is no %s, so nothing names the build this site serves"
              % config.get("record", "build.json"), file=sys.stderr)
        return 3
    with open(record_path, encoding="utf-8") as handle:
        record = json.load(handle)
    listed = record.get("files", {})
    commit = commit_of(record, config)
    problems = []

    if len(commit) != 40 or any(c not in "0123456789abcdef" for c in commit):
        print("RECORD: the record names %r, which is not a full 40-hex sha" % commit, file=sys.stderr)
        return 1
    if not have_commit(root, commit):
        try:
            git(root, "fetch", "--depth", "1", "origin", commit)
        except subprocess.CalledProcessError:
            pass
    if not have_commit(root, commit):
        print("RECORD: cannot decide - commit %s is not in this clone and could not be fetched, so "
              "the record is unchecked here, not disproved" % commit[:7], file=sys.stderr)
        return 3

    if not is_ancestor(root, commit):
        if shallow(root):
            # One grafted commit cannot place an earlier one in history. Ask for the history behind
            # it before calling the fact false.
            try:
                git(root, "fetch", "--unshallow", "origin")
            except subprocess.CalledProcessError:
                pass
        if not is_ancestor(root, commit):
            if shallow(root):
                print("RECORD: cannot decide - this clone is shallow and commit %s is not reachable "
                      "from it, so whether it is an ancestor of HEAD cannot be established here"
                      % commit[:7], file=sys.stderr)
                return 3
            problems.append("commit %s is not an ancestor of HEAD, so it is not a commit this "
                            "branch ever served" % commit[:7])

    should = set(served_paths(config, root))
    for path in sorted(should - set(listed)):
        problems.append("%s is served but not listed in the record" % path)
    for path in sorted(set(listed) - should):
        problems.append("%s is listed but this build does not serve it" % path)

    for path, expected in sorted(listed.items()):
        full = os.path.join(root, path)
        if not os.path.exists(full):
            problems.append("%s is listed but not on disk" % path)
            continue
        if sha256_file(full) != expected:
            problems.append("%s does not match the hash in the record" % path)
        if subprocess.run(["git", "-C", root, "cat-file", "-e", "%s:%s" % (commit, path)],
                          capture_output=True).returncode != 0:
            problems.append("%s is not in commit %s's tree" % (path, commit[:7]))

    if problems:
        for problem in problems:
            print("RECORD: " + problem, file=sys.stderr)
        return 1
    print("RECORD: %d listed file(s) all match on disk, all exist in commit %s, and the record lists "
          "exactly what this build serves (check version %s)" % (len(listed), commit[:7], VERSION))
    return 0


def load_config(path, root):
    if path is None:
        path = os.path.join(HERE, "record_check.json")
    if not os.path.exists(path):
        raise SystemExit("RECORD: no config at %s - a repository adopting this check needs one, "
                         "and a check with no config has nothing to check" % path)
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--config", default=None)
    parser.add_argument("--root", default=None)
    args = parser.parse_args(argv)
    config = load_config(args.config, args.root)
    root = args.root or os.path.dirname(HERE)
    return check(config, root)


if __name__ == "__main__":
    sys.exit(main())
