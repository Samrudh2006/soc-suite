#!/usr/bin/env python3
"""Every local file a shipped page asks for must be in the repo.

A page that requests a script the repository does not contain loads fine and
fails in the console: the reader sees nothing, and the only trace is a 404 in
devtools. loghawk's index.html, 404.html and privacy.html all asked for
system.js, which was never committed, so every visit fetched a missing file.

    python3 scripts/check_assets.py

Exits non-zero if any local reference cannot be resolved, and prints its own
coverage so a page that silently stopped being scanned shows up as a number.
"""

from __future__ import annotations

import glob
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

REF = re.compile(r'(?:src|href)\s*=\s*"([^"]+)"')
SKIP = ("http://", "https://", "//", "mailto:", "data:", "#", "javascript:")


def pages() -> list[str]:
    out = []
    for path in glob.glob(os.path.join(ROOT, "**", "*.html"), recursive=True):
        if os.sep + ".git" + os.sep in path:
            continue
        out.append(path)
    return sorted(out)


def main() -> int:
    missing: list[str] = []
    refs = 0
    scanned = pages()
    for path in scanned:
        base = os.path.dirname(path)
        html = open(path, encoding="utf-8", errors="replace").read()
        for ref in REF.findall(html):
            ref = ref.strip()
            if not ref or ref.startswith(SKIP):
                continue
            target = ref.split("#", 1)[0].split("?", 1)[0]
            if not target:
                continue
            refs += 1
            # A root-absolute href is served from the site root, which for these
            # repositories is the repository root, not the page's directory.
            if target.startswith("/"):
                resolved = os.path.normpath(os.path.join(ROOT, target.lstrip("/")))
            else:
                resolved = os.path.normpath(os.path.join(base, target))
            if not os.path.exists(resolved):
                missing.append("%s -> %s" % (os.path.relpath(path, ROOT), ref))
    for m in missing:
        print("MISSING %s" % m)
    print("%d pages scanned, %d local references, %d missing"
          % (len(scanned), refs, len(missing)))
    if not scanned:
        print("no pages found: the check would pass on nothing")
        return 1
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
