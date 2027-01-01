#!/usr/bin/env python3
"""record_check_drift.py - name every repository whose copy of the record check has drifted.

Five hand-written copies of one rule is how the same defect reached four repositories at once. This
check is what makes a copy visible: every repository that carries tools/record_check.py must carry the
canonical file with its stamp line, and a copy that differs in any other byte is named here.

    python3 tools/record_check_drift.py /tmp/ss-repos/*
    SOCSUITE_REPOS=/tmp/ss-repos python3 tools/record_check_drift.py

Exit 0 when every copy matches, 1 when one has drifted or a repository that serves a page has no copy,
3 when there is nothing to compare.
"""
from __future__ import annotations

import argparse
import glob
import hashlib
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CANONICAL = os.path.join(HERE, "record_check.py")
STAMP = re.compile(r'^CANONICAL_SHA256 = ".*"$', re.M)


def digest(text):
    return hashlib.sha256(STAMP.sub('CANONICAL_SHA256 = ""', text).encode("utf-8")).hexdigest()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("repos", nargs="*")
    parser.add_argument("--require", action="store_true",
                        help="a repository with a build.json must carry the check")
    args = parser.parse_args(argv)
    repos = list(args.repos)
    if not repos and os.environ.get("SOCSUITE_REPOS"):
        repos = sorted(glob.glob(os.path.join(os.environ["SOCSUITE_REPOS"], "*")))
    repos = [r for r in repos if os.path.isdir(os.path.join(r, ".git"))]
    if not repos:
        print("DRIFT: no repositories to compare", file=sys.stderr)
        return 3
    canonical = digest(open(CANONICAL, encoding="utf-8").read())
    drifted, missing, checked = [], [], 0
    for repo in repos:
        copy = os.path.join(repo, "tools", "record_check.py")
        name = os.path.basename(repo.rstrip("/"))
        if not os.path.exists(copy):
            if args.require and os.path.exists(os.path.join(repo, "build.json")):
                missing.append(name)
            continue
        checked += 1
        if digest(open(copy, encoding="utf-8").read()) != canonical:
            drifted.append(name)
    if drifted:
        print("DRIFT: %s carries a copy that is not the canonical check" % ", ".join(sorted(drifted)),
              file=sys.stderr)
    if missing:
        print("DRIFT: %s serves a page and carries no copy of the check" % ", ".join(sorted(missing)),
              file=sys.stderr)
    if drifted or missing:
        return 1
    print("DRIFT: %d cop%s of the check match the canonical file (%s)"
          % (checked, "y" if checked == 1 else "ies", canonical[:12]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
