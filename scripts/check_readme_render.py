#!/usr/bin/env python3
"""The README has to render: images resolve, pipes stay in tables, live links answer.

Three failures that no other guard in this repository can see, because they are
only visible in the rendered page:

1. An image the README points at that does not exist, or a remote image that
   answers 404. A README that renders with a broken image is a broken README,
   whatever its numbers say.
2. A line of pipes that is not in a table - a paragraph containing pipes, or a
   table header with no separator row under it, or a row cut loose by a blank
   line. GitHub renders those as literal pipes on the front page.
3. A live link that no longer answers. The worst failure a portfolio README can
   have is a dead "live page" button.

Remote checks are skipped, loudly, when there is no network, so the guard is safe
offline and honest about what it did not check.

    python3 scripts/check_readme_render.py
    python3 scripts/check_readme_render.py --offline    # local checks only
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import socket
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
README = os.path.join(ROOT, "README.md")
TIMEOUT = 10
# A rate limit is not a missing file. 403 and 429 are what raw.githubusercontent and
# camo return when a CI runner asks too often, so they are counted as unverified
# rather than as a broken image - otherwise a busy afternoon turns every repo red.
# A link that is gone and a link that could not be reached are different findings, and this guard
# reported both as exit 1 until 2027-01-02. A runner whose fetch of one link answered 503 turned a
# landing red for a reason that was not the landing, and the only way through would have been a
# standing waiver in land_skip.json - the same story as a missing module becoming a permanent
# exception. Gone is a failure; unreachable is cannot-decide, and cannot-decide exits 3.
GONE = {404, 410}
UNVERIFIABLE = {403, 429}
UNREACHABLE = {408, 425, 500, 502, 503, 504}


def verdict_for(code):
    """What a status means for the reader: "gone", "wrong", "unreachable", or "ok"."""
    if code == "nxdomain":
        # Deterministic: the name does not exist and will not exist next time. A link that is
        # wrong, not a fetch that could not be made - exit 1, so a dead domain gets fixed.
        return "wrong"
    if code is None:
        return "unreachable"
    if code in GONE:
        return "gone"
    if code in UNREACHABLE or code in UNVERIFIABLE:
        return "unreachable"
    if code >= 400:
        return "gone"
    return "ok"
SEP = re.compile(r"^\s*\|[\s:\-|]+\|\s*$")
MD_IMAGE = re.compile(r"!\[[^\]]*\]\(\s*([^)\s]+)")
HTML_IMAGE = re.compile(r"<img[^>]+src=[\"']([^\"']+)[\"']", re.I)
LIVE = re.compile(r"https://samrudh2006\.github\.io/[^\s)\"'<>*`]+")


class Net:
    """One place that decides whether the network is usable, so every check agrees."""

    def __init__(self, offline: bool) -> None:
        self.offline = offline
        self.cache: dict[str, object] = {}
        self.skipped = 0

    def status(self, url: str):
        if url in self.cache:
            return self.cache[url]
        if self.offline:
            self.skipped += 1
            return None
        code = None
        try:
            req = urllib.request.Request(url, method="HEAD",
                                         headers={"User-Agent": "readme-render-check"})
            with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
                code = r.status
        except urllib.error.HTTPError as e:
            code = e.code
            if code in (403, 405):  # some hosts refuse HEAD; try a GET before believing it
                try:
                    req = urllib.request.Request(url, headers={"User-Agent": "readme-render-check"})
                    with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
                        code = r.status
                except Exception:
                    pass
        except urllib.error.URLError as e:
            # A name that does not resolve is not a flaky fetch: asking again gives the same answer
            # every time, so it is a wrong link rather than cannot-decide. Everything else - a
            # timeout, a refused connection - could plausibly succeed on the next attempt.
            code = "nxdomain" if isinstance(getattr(e, "reason", None), socket.gaierror) else None
        except Exception:
            code = None
        if code == "nxdomain":
            self.cache[url] = code
            return code
        if code is None:
            self.offline = True
            self.skipped += 1
            return None
        self.cache[url] = code
        return code


def is_row(line: str) -> bool:
    s = line.strip()
    return s.startswith("|") and s.endswith("|") and len(s) > 1


def table_problems(lines):
    """Every line where a pipe would render outside a table, with its line number."""
    bad = []
    i, n = 0, len(lines)
    fence = False
    while i < n:
        line = lines[i]
        if line.strip().startswith("```"):
            fence = not fence
            i += 1
            continue
        if fence:
            i += 1
            continue
        if is_row(line):
            if i + 1 >= n or not SEP.match(lines[i + 1]):
                bad.append((i + 1, "table header without a separator row", line.strip()[:70]))
                i += 1
                continue
            j = i + 2
            while j < n and is_row(lines[j]):
                j += 1
            i = j
            continue
        if "|" in line and line.count("|") >= 2:
            bad.append((i + 1, "pipe outside a table", line.strip()[:70]))
        i += 1
    return bad


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--offline", action="store_true", help="local checks only")
    ap.add_argument("--readme", default=README,
                    help="check this file instead of the repository README (for proving the "
                         "difference between a link that is gone and one that cannot be reached)")
    args = ap.parse_args()

    if not os.path.exists(args.readme):
        print("no README.md at %s" % args.readme)
        return 1
    text = open(args.readme, encoding="utf-8").read()
    lines = text.split("\n")
    net = Net(args.offline)
    problems = []
    unreachable = []

    images = [(m.group(1), text[:m.start()].count("\n") + 1) for m in MD_IMAGE.finditer(text)]
    images += [(m.group(1), text[:m.start()].count("\n") + 1) for m in HTML_IMAGE.finditer(text)]
    local = remote = 0
    for src, line_no in images:
        if src.startswith(("http://", "https://")):
            remote += 1
            code = net.status(src)
            if code in UNVERIFIABLE:
                net.skipped += 1
            elif verdict_for(code) == "wrong":
                problems.append((line_no, "image host does not resolve", src[:70]))
            elif verdict_for(code) == "gone":
                problems.append((line_no, "image answers %d" % code, src[:70]))
            elif verdict_for(code) == "unreachable" and not args.offline:
                unreachable.append((line_no, "image could not be reached (%s)"
                                    % ("%d" % code if code is not None else "no answer"),
                                    src[:70]))
        else:
            local += 1
            path = src.split("#")[0].split("?")[0]
            if not os.path.exists(os.path.join(ROOT, path)):
                problems.append((line_no, "image is not in the repository", path[:70]))

    problems += table_problems(lines)

    live = sorted({u.rstrip('.,;:') for u in LIVE.findall(text)})
    for url in live:
        code = net.status(url)
        if code in UNVERIFIABLE:
            net.skipped += 1
        elif verdict_for(code) == "wrong":
            problems.append((0, "live link host does not resolve", url[:70]))
        elif verdict_for(code) == "gone":
            problems.append((0, "live link answers %d" % code, url[:70]))
        elif verdict_for(code) == "unreachable" and not args.offline:
            unreachable.append((0, "live link could not be reached (%s)"
                                % ("%d" % code if code is not None else "no answer"), url[:70]))

    for line_no, what, detail in sorted(problems):
        where = "line %d" % line_no if line_no else "link"
        print("PROBLEM %-7s %-38s %s" % (where, what, detail))

    print("%d images (%d local, %d remote), %d table lines scanned, %d live links%s"
          % (len(images), local, remote, len(lines), len(live),
             "" if not net.skipped else
             " - %d remote checks skipped (no network, or a rate limit)" % net.skipped))
    if not images and not live:
        print("the README references no images and no live link: the check would pass on nothing")
        return 1
    if problems:
        return 1
    if unreachable:
        for line_no, what, detail in sorted(unreachable):
            where = "line %d" % line_no if line_no else "link"
            print("UNDECIDED %-7s %-38s %s" % (where, what, detail))
        print("cannot decide: %d link(s) could not be reached, which is not the same finding as a "
              "link that is gone. This run does not prove the README's links are live."
              % len(unreachable))
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
