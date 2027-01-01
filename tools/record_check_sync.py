#!/usr/bin/env python3
"""record_check_sync.py - copy the canonical record check into a repository, with a stamp.

The canonical file is tools/record_check.py beside this script. A copy is byte-identical to it except
for the CANONICAL_SHA256 line, which is the digest of the canonical file with that same line blanked,
so a drifted copy can be named without keeping a second copy of the rule.

    python3 tools/record_check_sync.py --repo /tmp/gumpu
    python3 tools/record_check_sync.py --repo /tmp/gumpu --config tools/record_check.json
"""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CANONICAL = os.path.join(HERE, "record_check.py")
STAMP = re.compile(r'^CANONICAL_SHA256 = ".*"$', re.M)


def normalised(text):
    return STAMP.sub('CANONICAL_SHA256 = ""', text)


def digest(text):
    return hashlib.sha256(normalised(text).encode("utf-8")).hexdigest()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo", required=True, help="repository root to write the copy into")
    parser.add_argument("--config", default=None, help="config to copy to tools/record_check.json")
    args = parser.parse_args(argv)

    canonical = open(CANONICAL, encoding="utf-8").read()
    stamp = digest(canonical)
    target = os.path.join(args.repo, "tools", "record_check.py")
    os.makedirs(os.path.dirname(target), exist_ok=True)
    open(target, "w", encoding="utf-8").write(
        STAMP.sub('CANONICAL_SHA256 = "%s"' % stamp, canonical, count=1))
    print("wrote %s (canonical %s, check version %s)"
          % (target, stamp[:12], re.search(r'^VERSION = "(.*)"$', canonical, re.M).group(1)))
    if args.config:
        config_target = os.path.join(args.repo, "tools", "record_check.json")
        open(config_target, "w", encoding="utf-8").write(open(args.config, encoding="utf-8").read())
        print("wrote %s" % config_target)
    return 0


if __name__ == "__main__":
    sys.exit(main())
