"""No page may paint with a colour literal outside the block that defines it.

A hex value in the middle of a rule is a colour no guard can check and no theme
can move: the same page ends up carrying three palettes and the one that wins is
whichever duplicate block came last. The rule here is narrow on purpose - a
literal is fine where a token is defined (`:root{...}` or a theme block) and
nowhere else. Everywhere else it must be var(--token).

Usage: python3 scripts/check_no_raw_hex.py [--quiet]
"""

from __future__ import annotations

import glob
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HEX = re.compile(r"#[0-9a-fA-F]{3,8}\b")
# Where a literal is allowed to live: the declarations that define the palette.
DEFINITION = re.compile(r":root\s*\{[^}]*\}|html\[data-theme=[\"'][^\"']+[\"']\]\s*\{[^}]*\}",
                        re.S)
# A meta theme-color cannot hold a var(), so the browser-chrome colour is the one
# literal a page is allowed to state outside a token block.
META = re.compile(r"<meta\s+name=[\"']theme-color[\"']\s+content=[\"']#[0-9a-fA-F]{3,8}[\"']\s*/?>")


def pages() -> list[str]:
    out = [p for p in glob.glob(os.path.join(ROOT, "*.html"))]
    out += glob.glob(os.path.join(ROOT, "console", "*.js"))
    out += glob.glob(os.path.join(ROOT, "assets", "*.css"))
    return sorted(p for p in out if "engines" not in p and "samples" not in p)


def offenders(path: str) -> list[tuple[int, str]]:
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    # Blank out the definition blocks, keeping the line count so a report points
    # at the real line.
    masked = DEFINITION.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), text)
    masked = META.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), masked)
    found = []
    for match in HEX.finditer(masked):
        line = masked.count("\n", 0, match.start()) + 1
        context = text.splitlines()[line - 1].strip()
        found.append((line, context[:150]))
    return found


def main() -> int:
    total = 0
    for path in pages():
        for line, context in offenders(path):
            total += 1
            print("%s:%d: colour literal outside a token block - %s"
                  % (os.path.relpath(path, ROOT), line, context))
    if total:
        print("\n%d colour literal%s used where a token belongs. Define it in :root and "
              "refer to it with var(--name)." % (total, "" if total == 1 else "s"))
        return 1
    print("no page paints with a raw colour literal outside its token block")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
