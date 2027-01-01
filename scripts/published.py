#!/usr/bin/env python3
"""One list of what this site publishes, and the stamp that names the commit behind it.

The stamp used to name `GITHUB_SHA` - the commit the deploy ran on - which is not the same thing as
the newest commit that changed a file a reader can fetch. A docs-only or CI-only commit moves the
deploy and changes nothing served; worse, a site can serve a page from two commits behind while its
meta tag names the deploy and looks correct. pramana found exactly that on its own page on
2026-12-31: the tag named `bcf06ce` while `docs/CHECKS.md` was served from `196ea24`.

So the stamp names the newest commit that changed a published file, and it is written in two places
from one source: the `meta[name=build]` tag a reader sees, and `build.json` at the site root carrying
`commit`, `short` and `html_sha256` - the sha256 of the served HTML bytes - which is what makes the
claim checkable with two curls and a hash.

The rule that makes this satisfiable: the stamp's own files are not published. `build.json` and
`build.txt` are written by the stamp, so if they counted as published the newest published commit
would always be the stamp commit and the stamp could name nothing but itself.

    python3 scripts/published.py --commit    # the commit to name
    python3 scripts/published.py --write     # write the tag, build.txt and build.json
    python3 scripts/published.py --verify    # the three facts must agree, or exit 1
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGES = ["index.html", "docs.html", "coverage.html", "facts.html", "console.html"]
PUBLISHED = PAGES + ["console", "docs/reports", "llms.txt", "README.md", "docs/reports/manifest.json"]
STAMP_FILES = {"build.json", "build.txt"}
TAG = re.compile(r'<meta name="build" content="([^"]*)">')


def git(*args: str, root: str | None = None) -> str:
    out = subprocess.run(["git", "-C", root or ROOT] + list(args), capture_output=True, text=True)
    return out.stdout.strip()


def is_stamp_commit(sha: str, root: str | None = None) -> bool:
    """True when this commit changed nothing a reader reads except the stamp itself.

    soc-suite writes the tag into the artifact at deploy, so a committed stamp is unusual here -
    but anveshana commits its stamp, and the two paths must agree on the answer or the fleet has
    two definitions of one word. The test is a diff, not a path list: inserting the tag also
    rewrites the line it goes into, and build.json is published and changes on every stamp.
    """
    changed = [p for p in git("show", "--format=", "--name-only", sha, root=root).split() if p]
    if not changed or not set(changed) <= (set(PAGES) | STAMP_FILES):
        return False

    def body(text: str) -> str:
        return "".join(TAG.sub("", text).split())

    for name in sorted(set(changed) & set(PAGES)):
        if body(git("show", "%s^:%s" % (sha, name), root=root)) != \
                body(git("show", "%s:%s" % (sha, name), root=root)):
            return False
    return True


def newest_published_commit(root: str | None = None) -> str:
    """The newest commit that changed something a reader can fetch, or "" if git cannot say."""
    paths = [p for p in PUBLISHED if os.path.exists(os.path.join(root or ROOT, p))]
    if not paths:
        return ""
    # One git call for the whole list, then a content comparison only for the commits that are
    # stamp candidates. Asking per commit spawns a process each time and made this take minutes on
    # a repository with a long docs history.
    listing = git("log", "--max-count=200", "--format=%H", "--name-only", "HEAD", "--", *paths,
                 root=root)
    commits, current = [], None
    for line in listing.splitlines():
        line = line.strip()
        if not line:
            continue
        if len(line) == 40 and all(c in "0123456789abcdef" for c in line):
            current = (line, [])
            commits.append(current)
        elif current is not None:
            current[1].append(line)
    for sha, files in commits:
        if not set(files) <= (set(PAGES) | STAMP_FILES):
            return sha
        if not is_stamp_commit(sha, root=root):
            return sha
    return ""


def sha256(path: str, root: str | None = None) -> str:
    """The hash of the page's content, with line endings normalised to LF on both sides.

    A working tree is not the same bytes on every machine: a checkout with core.autocrlf writes
    CRLF where the blob holds LF, so a hash taken from disk disagrees with the file a reader
    downloads - on Windows only, which is the leg nobody runs locally. The comparison is about
    content, and the served file holds LF, so both sides are normalised before hashing and the
    note beside the hash says so.
    """
    with open(os.path.join(root or ROOT, path), "rb") as handle:
        return hashlib.sha256(handle.read().replace(b"\r\n", b"\n")).hexdigest()


def files_map(root: str | None = None) -> dict:
    """{repository-relative path: sha256 of its bytes} for everything this site publishes.

    Generated, never typed: a hand-kept file list is the same defect as a hand-kept citation list.
    The bytes hashed are the bytes on disk at the moment the record is written, which is the stamp
    commit's parent - the record names that commit, and it holds these exact bytes.

    The map is what lets a served-files check ask the site for every path and compare the bytes,
    rather than trusting a status. Without it a record proves one page hash and says nothing about
    the rest, which is how six repositories in this fleet ended up unable to prove what they serve.
    """
    base = root or ROOT
    found = {}
    for entry in PUBLISHED:
        path = os.path.join(base, entry)
        if os.path.isdir(path):
            for name in sorted(os.listdir(path)):
                full = os.path.join(path, name)
                if os.path.isfile(full) and name not in STAMP_FILES:
                    found[os.path.relpath(full, base).replace(os.sep, "/")] = raw_sha256(full)
        elif os.path.isfile(path) and entry not in STAMP_FILES:
            found[entry] = raw_sha256(path)
    return found


def raw_sha256(path: str) -> str:
    """The sha256 of the file's bytes as they are served - no normalisation, unlike html_sha256."""
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def write(commit: str, root: str | None = None) -> int:
    tag = '<meta name="build" content="%s">' % commit
    stamped = 0
    for name in PAGES:
        path = os.path.join(root or ROOT, name)
        if not os.path.exists(path):
            continue
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        if 'name="build"' in text:
            text = TAG.sub(tag, text)
        elif "<head>" in text:
            text = text.replace("<head>", "<head>\n" + tag, 1)
        else:
            continue
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        stamped += 1
    with open(os.path.join(root or ROOT, "build.txt"), "w", encoding="utf-8") as handle:
        handle.write(commit + "\n")
    with open(os.path.join(root or ROOT, "build.json"), "w", encoding="utf-8") as handle:
        json.dump({"commit": commit, "short": commit[:7],
                   "html_sha256": sha256("index.html", root=root),
                   "files": files_map(root),
                   "note": "the commit that last changed a published file; html_sha256 is the "
                           "served index.html with line endings normalised to LF, so a "
                           "reader can check the tag with two curls"},
                  handle, indent=1, sort_keys=True)
        handle.write("\n")
    print("stamped %s into %d page(s), build.txt and build.json" % (commit, stamped))
    return 0


def verify() -> int:
    problems = []
    with open(os.path.join(ROOT, "build.json"), encoding="utf-8") as handle:
        manifest = json.load(handle)
    commit = manifest.get("commit", "")
    with open(os.path.join(ROOT, "index.html"), encoding="utf-8") as handle:
        found = TAG.search(handle.read())
    served = sha256("index.html")   # content, with line endings normalised on both sides
    if not found:
        problems.append("index.html carries no meta[name=build] tag")
    elif found.group(1) != commit:
        problems.append("the meta tag names %s and build.json names %s"
                        % (found.group(1) or "(nothing)", commit or "(nothing)"))
    if manifest.get("short") != commit[:7]:
        problems.append("build.json short is %r and the commit is %r"
                        % (manifest.get("short"), commit[:7]))
    if manifest.get("html_sha256") != served:
        problems.append("build.json html_sha256 does not match the served index.html")
    # Three answers, never two: absent is not the same as unverifiable.
    if commit:
        present = subprocess.run(["git", "-C", ROOT, "cat-file", "-e", commit + "^{commit}"],
                                 capture_output=True).returncode == 0
        if not present:
            shallow = git("rev-parse", "--is-shallow-repository") == "true"
            problems.append("cannot verify: this clone is shallow and does not contain %s" % commit
                            if shallow else
                            "the commit this page names, %s, is not in this repository" % commit)
    # Print what was compared, not only the verdict: a verify that says "ok" and nothing else is a
    # check agreeing with itself when it is wrong.
    print("compared: meta tag %s | build.json commit %s | index.html sha256 %s"
          % (found.group(1) if found else "(no tag)", commit or "(none)", served[:16]))
    for problem in problems:
        print("FAIL " + problem)
    if not problems:
        print("stamp ok: meta tag, build.json and html_sha256 name %s" % commit)
    return 1 if problems else 0


def main() -> int:
    if "--write" in sys.argv:
        commit = os.environ.get("STAMP_COMMIT") or newest_published_commit() \
            or os.environ.get("GITHUB_SHA", "unknown")
        return write(commit)
    if "--verify" in sys.argv:
        return verify()
    commit = newest_published_commit()
    if not commit:
        print("cannot read the newest published commit from this clone", file=sys.stderr)
        return 2
    print(commit)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
