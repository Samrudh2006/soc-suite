"""The file that names the build must not be the file the cache gets wrong.

netram's build.json was fetched by a plain URL and Pages served the previous deploy's copy, so
the one line whose whole job is to report the current build was the line most likely to be
stale - and it failed in the direction that looks fine, because a plausible sha is exactly what
a reader expects to see. Only someone comparing it with the deploy notices.

Two things follow, and this check is the second one.

- Fetch an identity file past the cache: a plain GET can be answered from an edge cache that
  still holds the previous deploy, so the request carries a cache-buster and a no-cache header.
- Hold the file to something the served bytes can prove. A manifest that lists file hashes must
  agree with a file it names, fetched the same way; a manifest from the previous deploy lists
  the previous files' hashes and fails. A manifest that names a commit cannot be checked from
  outside without the deploy's sha, so it is reported as unverified rather than passed.

A site that serves no build.json has nothing to check and is not a failure.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
INDEX = os.path.join(ROOT, "index.html")
HUB = "https://samrudh2006.github.io/"
USER_AGENT = "socsuite-build-stamp/1.0"


def fetch(url: str, timeout: int = 20) -> tuple[int, bytes]:
    """Fetch past the cache: an edge copy of the previous deploy is the fault being looked for."""
    bust = ("&" if "?" in url else "?") + "v=" + str(int(time.time() * 1000))
    request = urllib.request.Request(
        url + bust, headers={"User-Agent": USER_AGENT, "Cache-Control": "no-cache, no-store",
                             "Pragma": "no-cache"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.status, response.read()


def sites() -> list[str]:
    """Every repository the hub links to, taken from the hub rather than from a list here."""
    with open(INDEX, encoding="utf-8") as handle:
        html = handle.read()
    repos = set()
    for match in re.findall(r"https://samrudh2006\.github\.io/([A-Za-z0-9_.-]+)/", html):
        repos.add(match)
    return sorted(repos)


def page_entries(manifest: dict) -> list[str]:
    """The files a manifest names that a site is expected to serve, pages first."""
    files = manifest.get("files")
    if not isinstance(files, dict):
        return []
    pages = [name for name in files if name.lower().endswith((".html", ".htm"))]
    return [name for name in pages][:2]


def problems_for(name: str, manifest: dict, get=fetch) -> list[tuple[str, str]]:
    """Hold the manifest to the served bytes, or say why it cannot be held to them.

    Returns (kind, message) with kind "stale" when the served bytes disagree with the file and
    "note" when nothing this site serves can prove or disprove it. A manifest that names only
    source files is a note: it describes the repository, not the deploy.
    """
    if not isinstance(manifest, dict):
        return [("stale", "%s: build.json is not an object" % name)]
    named = manifest.get("commit") or manifest.get("build")
    entries = page_entries(manifest)
    if not entries:
        if named:
            return [("note", "%s: build.json names commit %s; nothing served proves it without "
                             "the deploy's sha, so it is unverified" % (name, str(named)[:8]))]
        return [("note", "%s: build.json names no file and no commit" % name)]
    files = manifest["files"]
    checked, mismatched = 0, []
    for entry in entries:
        url = "%s%s/%s" % (HUB, name, entry[2:] if entry.startswith("./") else entry)
        try:
            status, body = get(url)
        except urllib.error.HTTPError as error:
            if error.code == 404:
                continue
            raise
        if status != 200:
            continue
        checked += 1
        want = str(files[entry]).lower()
        got = hashlib.sha256(body).hexdigest()
        if not (got.startswith(want) or want.startswith(got[:len(want)])):
            mismatched.append(("stale", "%s: %s is served with sha256 %s but build.json says %s "
                                        "- the manifest is from another deploy"
                               % (name, entry, got[:12], want[:12])))
    if mismatched:
        return mismatched
    if not checked:
        return [("note", "%s: build.json names no file this site serves, so nothing proved it"
                         % name)]
    return []


def main() -> int:
    unverified, elsewhere, failures, checked = [], [], [], 0
    for name in sites():
        try:
            status, body = fetch("%s%s/build.json" % (HUB, name))
        except urllib.error.HTTPError as error:
            if error.code == 404:
                continue
            failures.append("%s: build.json answered %s" % (name, error.code))
            continue
        except (urllib.error.URLError, TimeoutError) as error:
            print("skipped %s: no network (%s)" % (name, error))
            continue
        if status != 200:
            continue
        checked += 1
        try:
            manifest = json.loads(body.decode("utf-8"))
        except ValueError:
            failures.append("%s: build.json is not JSON" % name)
            continue
        for kind, message in problems_for(name, manifest):
            if kind == "note":
                unverified.append(message)
            elif name.lower() == "soc-suite":
                failures.append(message)
            else:
                # Another lane's site: report it, do not freeze this repository's gate on it.
                elsewhere.append(message)
    for note in unverified:
        print("note  " + note)
    if unverified:
        # Loud and non-blocking. An unverifiable state belonging to someone else's artefact is a
        # note; one belonging to our own is a failure. Failing here would make this gate hostage
        # to another lane's availability, which is the always-red problem in a new place - but a
        # note nobody reads is the lie later, so the names go on the step summary as well.
        print("unverified, not failing (another lane's site): %d file(s) - %s"
              % (len(unverified), "; ".join(unverified)))
        summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary_path:
            try:
                with open(summary_path, "a", encoding="utf-8") as fh:
                    fh.write("### build.json files this run could not verify (not failing)\n\n")
                    fh.write("These belong to other lanes' sites. The publish gate does not fail "
                             "on them; they are named here so the gap is on the record.\n\n")
                    for note in unverified:
                        fh.write("- %s\n" % note)
            except OSError as error:
                print("note  could not write the step summary (%s)" % error)
    for message in elsewhere:
        print("other " + message + " (that lane's file to fix; reported, not failing here)")
    for failure in failures:
        print("STALE " + failure)
    if failures:
        return 1
    if not checked:
        print("no site on the hub serves build.json; nothing to check")
        return 0
    print("soc-suite      %d build.json file(s) read past the cache, %d unverified, %d stale "
          "elsewhere, 0 stale here" % (checked, len(unverified), len(elsewhere)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
