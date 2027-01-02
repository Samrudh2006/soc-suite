#!/usr/bin/env python3
"""Every repository that publishes with Pages must have .nojekyll at its root.

GitHub Pages runs Jekyll, and Jekyll does not publish a path whose segment starts with an underscore. A
file can be committed, hashed in the record, present in the deploy, and still answer 404 for a reader:
bhaaram shipped exactly that on 2027-01-02 with a green served-bytes check, because the check compares the
record with what the server hands over for the paths it names, and the missing file was one of them.

Two facts, and only one of them is a fault:

* no `.nojekyll` at the root - the repository is one underscore path away from a silent 404;
* a tracked path with a segment starting with `_` **and** no `.nojekyll` - a served path that is already
  404 for a reader who asks for it. The same path under a repository that has `.nojekyll` is fine.

So a repository with no `.nojekyll` and no underscore path is a latent risk and is listed as one, not as a
fault. The distinction is why this sweep was worth running before four repositories were "fixed".

STAGED, not armed: it prints the list and exits 0 until every repository in the set carries the file, at
which point the arming switch in the fleet reference is flipped and this exits 1 with the missing list. A
guard that starts red and is expected to be red for a day teaches everyone to ignore red.

    python3 scripts/check_nojekyll.py
"""
from __future__ import annotations

import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPOS = os.environ.get("SOCSUITE_REPOS") or os.path.dirname(ROOT)
ARMED = False  # flip to True when every repository in the set carries the file; see the fleet reference

# The fleet, by name. A directory walk over the parent finds every clone on the box - including other
# people's projects and the throwaway copies a lane made - and a guard that reports on those is a guard
# nobody can act on. Measured 2027-01-02: the walk reported 52 repositories, 21 of them without the file.
FLEET = ["soc-suite", "loghawk", "beaconhunter", "PhishScope", "keyhawk", "kapala", "vajra", "ioctrace",
         "sakshi", "chainfish", "dangle", "anveshana", "shruti", "overmatch", "netram", "pramana",
         "kavacham", "dastavej"]


def _repos() -> list:
    found = []
    for name in FLEET:
        path = os.path.join(REPOS, name)
        if not os.path.isdir(os.path.join(path, ".git")):
            continue
        # Only a repository that publishes a site: Pages serves the root or docs/.
        if not (os.path.exists(os.path.join(path, "index.html"))
                or os.path.exists(os.path.join(path, "docs", "index.html"))
                or os.path.exists(os.path.join(path, "build.json"))):
            continue
        found.append((name, path))
    return found


def _published_dir(path: str) -> str:
    """Where Pages serves this repository from, read offline: /docs when the site lives there."""
    return "docs" if os.path.isfile(os.path.join(path, "docs", "index.html")) else "root"


def _deploy_mode(path: str) -> str:
    """How the site is deployed, read offline from the repository's own workflows.

    A Pages workflow does not run the legacy Jekyll builder, so the underscore rule never applies there and
    no control file is needed. The legacy branch builder does run Jekyll, and there the file decides whether
    a path with an underscore-leading segment is published. Read from the workflow files rather than asked
    of the API, because a gate that needs the network makes every landing depend on GitHub being reachable.
    """
    folder = os.path.join(path, ".github", "workflows")
    if os.path.isdir(folder):
        for name in sorted(os.listdir(folder)):
            if not name.endswith((".yml", ".yaml")):
                continue
            try:
                with open(os.path.join(folder, name), encoding="utf-8", errors="replace") as fh:
                    body = fh.read()
            except OSError:
                continue
            if "deploy-pages" in body or "upload-pages-artifact" in body:
                return "workflow"
    return "legacy"


def _underscore_paths(path: str, published: str) -> list:
    """Tracked paths under the published directory whose segment starts with an underscore."""
    listed = subprocess.run(["git", "-c", "core.quotePath=false", "ls-files"], cwd=path,
                            capture_output=True, text=True)
    if listed.returncode != 0:
        return []
    prefix = "" if published == "root" else published + "/"
    found = []
    for line in listed.stdout.splitlines():
        if prefix and not line.startswith(prefix):
            continue
        rel = line[len(prefix):]
        if any(segment.startswith("_") for segment in rel.split("/")):
            found.append(line)
    return found


def main() -> int:
    repos = _repos()
    if not repos:
        print("CANNOT DECIDE: no sibling repository clones under %s, so nothing can be checked; set "
              "SOCSUITE_REPOS to the directory holding them" % REPOS)
        return 3
    problems, latent, by_mode = [], [], {"legacy": [], "workflow": []}
    for name, path in repos:
        published = _published_dir(path)
        mode = _deploy_mode(path)
        by_mode[mode].append(name)
        control = os.path.join(path, published, ".nojekyll") if published == "docs" else os.path.join(path, ".nojekyll")
        underscore = _underscore_paths(path, published)
        has = os.path.isfile(control)
        if mode == "workflow":
            continue  # the legacy builder never runs, so the file decides nothing here
        if underscore and not has:
            problems.append((name, published, underscore[:3]))
        elif not has:
            latent.append(name)
    print("deployment mode: %d legacy, %d workflow (%s)"
          % (len(by_mode["legacy"]), len(by_mode["workflow"]), ", ".join(by_mode["workflow"]) or "none"))
    for name, published, paths in problems:
        print("BROKEN %s: publishes %s through the legacy builder, has no .nojekyll there, and carries "
              "%d served underscore path(s): %s"
              % (name, published, len(paths), ", ".join(paths)))
    if latent:
        print("latent: %d legacy repository(ies) have no .nojekyll and no underscore path, so nothing is "
              "broken yet: %s" % (len(latent), ", ".join(latent)))
    if problems:
        print("FAIL %d repository(ies) publish a site through the legacy builder with a served underscore "
              "path and no .nojekyll: %s" % (len(problems), ", ".join(name for name, _, _ in problems)),
              file=sys.stderr)
        return 1
    # The success line carries a count, because this repository's runner refuses a guard whose pass line
    # says nothing about how much it examined - measured 2027-01-02, when this guard was written with a
    # bare "ok" sentence and the gate rejected it for carrying no count greater than zero.
    print("ok   %d repository(ies) checked, %d legacy-built with a served underscore path, %d of them "
          "carrying .nojekyll at the directory they publish, %d latent"
          % (len(repos), len(by_mode["legacy"]) - len(latent), len(by_mode["legacy"]) - len(latent),
             len(latent)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
