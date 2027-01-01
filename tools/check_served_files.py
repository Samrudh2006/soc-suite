#!/usr/bin/env python3
"""Every file the page fetches at runtime is actually served, checked over HTTP.

A check that reads the repository cannot see a hosting rule. gumpu's Use now fetched
data/index/_techniques.json - committed, present, hashed in its build record - and the served site
answered 404 for the whole time the control was thought to be done. The build record proved the file was in the tree and the reader
check proved the page rendered; neither could prove the server hands the file over.

So this fetches. It reads the paths the page asks for at load, GETs each from the deployed site
with a cache-buster, and requires a 200 with a body.

Two hosting facts this reads, both measured across the fleet and both worth knowing before a 404
is blamed on a page:

  * GitHub Pages does not serve a path with a segment starting with `_` while Jekyll is
    processing the site, and a `.nojekyll` at the root stops that. Measured: 5 repositories of 5
    with `.nojekyll` serve every underscored path they have (loghawk's four __init__.py,
    soc-suite's, PhishScope's engine/__init__.py, chainfish's, vajra's two, and gumpu's
    _techniques.json at 13:56); 2 of 2 without it serve none (ioctrace, beaconhunter). The rest
    have no underscored path, so they are silent rather than contrary. gumpu's path answering 200
    and then 404 two minutes later was the rename landing between the two readings, not a rule
    changing. `.nojekyll` itself may or may not be served, and a 404 on it proves nothing about
    whether it exists: measured 2027-01-01, ioctrace answered 200 for it on a legacy deploy and
    netram answered 404 with the file committed at the root and the page built from that commit
    live. So this is not a dotfile-exclusion story either, and a 404 on the marker is not the
    answer to "does this repository have one" - read the tracked tree for that
    (`git ls-tree -r --name-only HEAD | grep nojekyll`), because the marker is a Jekyll control
    file and whether the site hands it back is a separate question.
  * Some repositories publish a subdirectory as the site root: PhishScope and chainfish publish
    from docs/, so docs/engine/__init__.py is served at /engine/__init__.py and the repository
    path answers 404. Both effects are real and they overlap, so one 404 tells you nothing until
    you know the publish root.

The rule, settled on 2027-01-01 with the deploy type attached, because it reads as universal while
one repository looked like a counter-example:

  * A legacy Pages build (build_type legacy, source branch main) does not serve a path with a
    segment starting with an underscore unless a `.nojekyll` sits at the published root.
  * A workflow build (build_type workflow) has no Jekyll step, so the underscore is served either
    way. soc-suite is the only workflow build in the fleet; every other repository is legacy.
  * PhishScope was the apparent exception - legacy from /docs, and it serves engine/__init__.py.
    It is not an exception: it carries docs/.nojekyll, committed, and that is the file the legacy
    build reads. Checked with `gh api repos/<repo>/pages`, not inferred from the served result.

Measured the same day on ioctrace, legacy, same host, two minutes apart, cache-busted, with a
known-good control: `.nojekyll` 200 (was 404), ioctrace/__init__.py 200 (was 404),
ioctrace/__main__.py 200 (was 404), ioctrace/sources/__init__.py 200 (was 404). So the rule holds
for files on a legacy deploy, and it is the absence of the file that decides, not the underscore.

In proportion: ioctrace's own page never fetched those paths, so nothing a reader did was broken
there. The case that mattered was gumpu, whose Use now control fetched data/index/_techniques.json -
committed, hashed, in its build record - and the site answered 404 for the whole time the control
was thought to be done.

So the underscore is not a failure on its own - a page with no underscored path does not need the
file - it is the explanation attached to a 404 the guard has already found.

Exit 0 every path served, 1 a path not served, 3 the site could not be reached (cannot decide -
a network failure is not a pass and is not a defect in the tree).

    python3 scripts/check_served_files.py
    python3 scripts/check_served_files.py --base http://127.0.0.1:8000/
"""
from __future__ import annotations

import json

import argparse
import os
import re
import sys
import urllib.error
import urllib.request

# ROOT is where the pages live. It defaults to the repository this file sits in, and
# --root overrides it: run from somewhere else, the default reads a directory with no
# pages in it, and a guard that examined nothing must not report ok.
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# Derived from the repository this file lives in, not written down: a copy that carries a constant
# is a copy that checks the origin repository's site from somewhere else, which is what happened when
# gumpu's default shipped with this file into soc-suite and the live job reported gumpu's paths as
# 404s from soc-suite's deploy. A default that happens to be right in the origin repository is the
# most dangerous kind, because it passes there and fails everywhere it spreads.
BASE = "https://samrudh2006.github.io/%s/" % os.path.basename(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
PAGES = ("index.html",)

# Paths a page fetches without the literal being findable. This copy came from gumpu carrying
# gumpu's list, and two of those files are not soc-suite's: the first run against soc-suite's own
# site reported results/measurement.json and data/index/techniques.json as 404 when nothing on this
# page asks for them. A copied constant is a false FAIL here and a false PASS in the other
# direction, so the list is per repository: soc-suite's page fetches its own fonts, mech.js and
# suite-mark.svg, and those are found by the extraction. build.json stays because the stamp fetch
# is real.
EXTRA_PATHS = ("build.json",)

FETCH = re.compile(r"""fetch\(\s*['"]([^'"]+)['"]""")
# A page usually does not fetch at the call site: it calls a helper, getJSON("data/x.json").
# The literal is still in the page, and a reader can see it, so the extraction reads it too
# rather than being told about it in a config list - a list someone forgets to add to is a
# false pass waiting to happen ("ok, every path served" while the important one is invisible).
HELPER = re.compile(r"""[A-Za-z_$][\w$.]*\(\s*['"]([^'"]+\.(?:json|txt|csv|tsv|xml|svg))['"]""")
LITERAL = re.compile(r"""path:\s*['"]([^'"]+)['"]""")


def fetched_paths(root=None) -> tuple:
    """(paths by source, count of fetches that are built at runtime).

    The paths are split by where they were found, because a count that stops matching the
    code is the one thing that shows a path has gone invisible: if a page grows a fourth
    helper-built fetch and the "from the page" number does not move, that is visible without
    anyone remembering to update anything.
    """
    sources = {"fetch": set(), "helper": set(), "literal": set(), "tag": set(),
               "extra": set(EXTRA_PATHS)}
    paths, dynamic = (sources["fetch"] | sources["helper"] | sources["literal"] |
                      sources["tag"] | sources["extra"]), 0
    root = root or ROOT
    seen_pages = 0
    for page in PAGES:
        full = os.path.join(root, page)
        if not os.path.exists(full):
            print("note %s is not under %s, so it was not read" % (page, root))
            continue
        seen_pages += 1
        text = open(full, encoding="utf-8").read()
        # The page's own scripts and stylesheet are fetched at load too, by the browser
        # rather than by fetch(), and they are the files whose absence breaks a page hardest.
        for ref in re.findall(r"""<(?:script[^>]+src|link[^>]+href)=["']([^"']+)["']""", text):
            if not ref.startswith(("http://", "https://", "//", "#", "data:")):
                sources["tag"].add(ref)
        # An image is the most visible thing a page can fail to serve, so the fourth source is
        # every image reference the browser resolves at load: img src, img/source srcset (first
        # URL of each candidate), and a video poster.
        for ref in re.findall(r"""<img[^>]+src=["']([^"']+)["']""", text):
            if not ref.startswith(("http://", "https://", "//", "#", "data:")):
                sources["tag"].add(ref)
        for ref in re.findall(r"""<source[^>]+srcset=["']([^"']+)["']""", text):
            first = ref.split(",")[0].strip().split(" ")[0]
            if first and not first.startswith(("http://", "https://", "//", "data:")):
                sources["tag"].add(first)
        for ref in re.findall(r"""<video[^>]+poster=["']([^"']+)["']""", text):
            if not ref.startswith(("http://", "https://", "//", "data:")):
                sources["tag"].add(ref)
        # A page usually keeps its fetches in the scripts it loads, not in the HTML, so the
        # extraction reads those too. Reading only the page missed every path on gumpu.
        for src in re.findall(r"""<script[^>]+src=["']([^"']+)["']""", text):
            if src.startswith(("http://", "https://", "//")):
                continue
            script = os.path.join(root, src.split("?")[0])
            if os.path.exists(script):
                text += "\n" + open(script, encoding="utf-8").read()
        for match in HELPER.finditer(text):
            url = match.group(1)
            rest = text[match.end():match.end() + 3].lstrip()
            if "+" in url or "${" in url or rest.startswith("+"):
                dynamic += 1
                continue
            sources["helper"].add(url)
        for match in FETCH.finditer(text):
            url = match.group(1)
            rest = text[match.end():match.end() + 3].lstrip()
            # A fetch built at runtime is not a file to check: "./rules/" + f names a
            # directory, and a directory answers 404 for a reason that has nothing to do with
            # the deploy.
            if "+" in url or "${" in url or rest.startswith("+") or url.endswith("/"):
                dynamic += 1
                continue
            sources["fetch"].add(url)
        # The console's sample list: each entry is a path it fetches by literal. A literal
        # that is only the first half of a concatenation - path: "rules/" + f - is a
        # directory, not a file, and fetching it answers 404 for a reason that has nothing to
        # do with the deploy.
        for match in LITERAL.finditer(text):
            rest = text[match.end():match.end() + 3].lstrip()
            if rest.startswith("+") or match.group(1).endswith("/"):
                dynamic += 1
                continue
            sources["literal"].add("./" + match.group(1))
    clean = set()
    for path in paths:
        path = path.split("?")[0]
        path = path[2:] if path.startswith("./") else path
        if path and not path.startswith(("http://", "https://", "#")):
            clean.add(path)
    out = {}
    for name, group in sources.items():
        got = set()
        for path in group:
            path = path.split("?")[0]
            path = path[2:] if path.startswith("./") else path
            if path and not path.startswith(("http://", "https://", "#")):
                got.add(path)
        out[name] = got
    merged = set().union(*out.values())
    return sorted(merged), dynamic, out, seen_pages


def wait_for_build(base: str, sha: str, timeout: int):
    """Wait for the deploy that serves this commit, then check. Returns the seconds waited,
    or None if it never landed.

    A guard that fetches the deployed site cannot pass on the push that adds a file: the
    deploy serving it has not happened yet. Gating on push would refuse the landing it exists
    to allow, so the wait is bounded and it says how long it waited - a slow deploy then reads
    as slow, not as a broken page, and a deploy that never lands is undecided (exit 3) rather
    than red.
    """
    import time
    started = time.time()
    while True:
        elapsed = int(time.time() - started)
        try:
            with urllib.request.urlopen(base + "build.json?cb=%d" % int(time.time()), timeout=20) as r:
                doc = json.loads(r.read().decode("utf-8"))
            named = str(doc.get("sha") or doc.get("commit") or "")
            if named.startswith(sha) or sha.startswith(named[:7]) and named:
                return elapsed
        except Exception:
            pass
        if elapsed >= timeout:
            return None
        time.sleep(min(15, max(2, timeout // 20)))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", default=BASE, help="the deployed site root to fetch from")
    parser.add_argument("--root", default=None,
                        help="the repository holding the pages (default: the one this file is in)")
    parser.add_argument("--wait-for", default=None,
                        help="wait for the deployed build.json to name this commit before checking")
    parser.add_argument("--timeout", type=int, default=600,
                        help="how long to wait for that build, in seconds (default 600)")
    args = parser.parse_args()
    base = args.base if args.base.endswith("/") else args.base + "/"

    if args.wait_for:
        waited = wait_for_build(base, args.wait_for, args.timeout)
        if waited is None:
            print("skip the deployed site did not serve build %s within %ds, so nothing was "
                  "proved either way" % (args.wait_for[:7], args.timeout))
            return 3
        print("waited %ds for build %s to be served" % (waited, args.wait_for[:7]))

    nojekyll = os.path.exists(os.path.join(args.root or ROOT, ".nojekyll"))
    paths, dynamic, by_source, pages_read = fetched_paths(args.root)
    if not paths:
        print("FAIL no runtime fetch was found in %s, so this check examined nothing"
              % ", ".join(PAGES), file=sys.stderr)
        return 1
    if not pages_read:
        print("FAIL none of the pages %s were found under %s, so nothing on them was read; "
              "pass --root" % (", ".join(PAGES), args.root or ROOT), file=sys.stderr)
        return 1

    # Which build was this run against? A file's status can change under you mid-deploy: one
    # scan read a path as 200 and the same path as 404 two minutes later, with the served
    # script switching between the two, and both readings were true when taken. A scan that
    # names its commit can tell "not deployed yet" from "not served".
    served_build = None
    try:
        with urllib.request.urlopen(base + "build.json?cb=%d" % os.getpid(), timeout=20) as r:
            doc = json.loads(r.read().decode("utf-8"))
        served_build = str(doc.get("sha") or doc.get("commit") or "")[:7] or None
    except Exception:
        served_build = None
    print("checked against build %s served at %s" % (served_build or "unknown (no build.json)", base))

    underscore = [path for path in paths if any(part.startswith("_") for part in path.split("/"))]
    problems, unreachable = [], 0
    print("fetched at runtime: %d static path(s) - %d from the page's fetch calls, %d from the "
          "page's helper calls, %d from path: literals, %d from EXTRA_PATHS - and %d built at "
          "runtime and not checked here"
          % (len(paths), len(by_source["fetch"]), len(by_source["helper"]),
             len(by_source["literal"]), len(by_source["extra"]), dynamic))
    print("also fetched by the browser at load: %d script, style, image and poster tag(s)"
          % len(by_source["tag"]))
    for path in paths:
        url = base + path + "?cb=%d" % os.getpid()
        try:
            with urllib.request.urlopen(url, timeout=20) as response:
                body = response.read()
                status = response.status
        except urllib.error.HTTPError as error:
            why = ""
            if error.code == 404 and any(part.startswith("_") for part in path.split("/")) and not nojekyll:
                why = (" - this is the Jekyll underscore rule: a path with an underscore segment is "
                       "not served while Jekyll processes the site, and a .nojekyll at the root "
                       "stops it")
            problems.append("%s answers %d at %s%s" % (path, error.code, base, why))
            continue
        except (urllib.error.URLError, OSError) as error:
            unreachable += 1
            print("  cannot fetch %s (%s)" % (url, error))
            continue
        if status != 200 or not body:
            problems.append("%s answers %d with %d bytes" % (path, status, len(body)))
            continue
        print("  200  %-46s %d bytes" % (path, len(body)))

    if underscore and not nojekyll:
        # Not a failure on its own: a page with no underscored path does not need the file. It is
        # the explanation attached to a 404, above, where the evidence points at the hosting rule.
        print("note %d fetched path(s) carry an underscore segment and this repository has no "
              ".nojekyll; if one of them answers 404, that is the cause" % len(underscore))
    # Two ways this extraction lies, both seen in the fleet, so a reader who meets a 404 here
    # knows what to check before changing a page that was fine:
    #   1. a directory is not a file - "rules/" and "./loghawk/" answer 404 for a reason that
    #      has nothing to do with the deploy, and a static scan cannot always tell;
    #   2. prose looks like a path - one page's error string reads "_techniques.json is not on
    #      this site", which a scanner reads as a fetch target.
    if underscore:
        print("note %d fetched path(s) carry an underscore segment; .nojekyll is %s"
              % (len(underscore), "present" if nojekyll else "MISSING"))
    if unreachable == len(paths):
        print("skip %s could not be reached, so nothing was proved either way" % base)
        return 3
    if problems:
        print("FAIL the deployed site does not serve what the page fetches", file=sys.stderr)
        for problem in problems:
            print("     " + problem, file=sys.stderr)
        return 1
    print("ok   every one of %d runtime-fetched path(s) is served by %s" % (len(paths), base))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
