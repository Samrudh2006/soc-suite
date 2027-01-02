#!/usr/bin/env python3
"""Report which repositories are behind on the fleet's landing script. It never fails a build.

Every repository that lands itself carries its own byte-identical copy of `tools/push.sh` and a
guard, `scripts/check_push_copy.py`, whose literal is the sha256 of the canonical file. The copy
proves itself against that literal, and nothing in the copy can prove the literal is current - a
repository with an old literal and an old copy is green while the canonical file has moved on.

So this reads each repository's recorded literal from its guard and compares it with the canonical
file here. It reports; it does not gate. A repository being behind on push.sh is not a reason to stop
publishing the hub, and a check that can turn soc-suite's deploy red for another repository's state
is the fault this hub spent 2027-01-02 removing.

    python3 scripts/report_push_copies.py            # print the table, always exit 0
    python3 scripts/report_push_copies.py --strict   # exit 1 when any copy is behind, for a lane
"""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import sys
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CANONICAL = os.path.join(ROOT, "tools", "push.sh")

# Every repository that lands itself with a copy of the canonical file. A repository that lands
# through its own script instead (dastavej's commit.sh, chainfish's and loghawk's push.sh) is not
# here: it is already self-contained, and a copy would be a second landing path in one tree.
COPIES = ["beaconhunter", "pramana", "vajra"]
RAW = "https://raw.githubusercontent.com/Samrudh2006/%s/main/scripts/check_push_copy.py"
LITERAL = re.compile(r'CANONICAL_SHA256\s*=\s*"([0-9a-f]{64})"')


def canonical() -> str:
    with open(CANONICAL, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def recorded(repo: str) -> tuple[str, str]:
    """(the literal that repository records, or "", and why it could not be read)."""
    try:
        with urllib.request.urlopen(RAW % repo, timeout=30) as response:
            text = response.read().decode("utf-8", "replace")
    except (urllib.error.URLError, OSError) as exc:
        return "", "cannot read its guard: %s" % exc
    match = LITERAL.search(text)
    if not match:
        return "", "its guard records no CANONICAL_SHA256"
    return match.group(1), ""


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--strict", action="store_true",
                        help="exit 1 when any copy is behind, for a lane to use as a check")
    args = parser.parse_args(argv)

    want = canonical()
    behind = []
    for repo in COPIES:
        got, why = recorded(repo)
        if why:
            behind.append(repo)
            print("unknown %-12s %s" % (repo, why))
            print("::warning title=push.sh copy::%s: %s" % (repo, why))
        elif got == want:
            print("ok      %-12s %s" % (repo, got[:16]))
        else:
            behind.append(repo)
            print("behind  %-12s records %s, canonical is %s" % (repo, got[:16], want[:16]))
            print("::warning title=push.sh copy::%s records %s but the canonical tools/push.sh is "
                  "%s - bump its check_push_copy.py literal and copy the file again"
                  % (repo, got[:16], want[:16]))
    if not behind:
        print("every copy of the landing script is current (%s)" % want[:16])
        return 0
    print("%d of %d cop(ies) are behind or unknown; this report does not fail a build"
          % (len(behind), len(COPIES)))
    return 1 if args.strict else 0


if __name__ == "__main__":
    sys.exit(main())
