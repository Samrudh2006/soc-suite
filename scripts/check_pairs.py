#!/usr/bin/env python3
"""Refuse a landing that moves a source without the artifact derived from it.

A derived artifact and its source are one change. Five landings in four repositories in one day
went out with them apart, and each time the artifact was written by a script that nobody ran:

  dangle   build.json said "commit" where the normaliser knew "generated_from_commit"
  sakshi   build.json after a served file was added
  dangle   runner.json after a stamp
  shruti   the served record, and pramana's, after the files they describe moved
  loghawk  engine-bundle.json after CLI edits, so the deployed console ran the previous engine

The gate does not know about "records": it reads a declared list of source -> artifact pairs per
repository from land.json, each with the writer that produces the artifact. Two failures are
different and are reported as different things:

  * a source moved, a pair declares it, and the artifact did not move with it
    -> the writer did not run (a forgotten step);
  * a source moved and no pair declares it
    -> the declaration is missing (a gap in land.json, not in the landing).

A repository whose land.json entry has no "pairs" key is refused, not passed: an absent
declaration is not a statement that there is nothing to declare. A repository that genuinely has
no derived artifact says so with an empty list and a no_pairs_reason.

    python3 scripts/check_pairs.py              # check the last landing in each repository
    python3 scripts/check_pairs.py --self-test  # prove both directions on a throwaway repository

Clones come from FLEET_CLONES (default /tmp/ss-repos). A repository whose clone is missing is
cannot-decide (exit 3), not red: the guard could not look.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LAND = os.path.join(ROOT, "land.json")
CLONES = os.environ.get("FLEET_CLONES", "/tmp/ss-repos")


def glob_to_re(pattern: str) -> str:
    """`**` crosses a directory separator, `*` does not. fnmatch would let `*` cross one."""
    out = []
    i = 0
    while i < len(pattern):
        if pattern.startswith("**", i):
            out.append(".*")
            i += 2
            if i < len(pattern) and pattern[i] == "/":
                i += 1
                out.append("")           # the slash is already inside .*
            continue
        char = pattern[i]
        if char == "*":
            out.append("[^/]*")
        elif char == "?":
            out.append("[^/]")
        else:
            out.append(re.escape(char))
        i += 1
    return "^" + "".join(out) + "$"


def matches(path: str, patterns) -> bool:
    return any(re.match(glob_to_re(p), path) for p in patterns)


def changed_files(clone: str) -> list[str] | None:
    result = subprocess.run(["git", "-C", clone, "diff", "--name-only", "HEAD~1", "HEAD"],
                            capture_output=True, text=True)
    if result.returncode != 0:
        return None
    return [line for line in result.stdout.splitlines() if line.strip()]


def check_repo(name: str, entry: dict, clone: str) -> tuple[list[str], list[str]]:
    """(failures, undecided) for one repository."""
    if "pairs" not in entry:
        return ["%s: land.json has no \"pairs\" key, so this repository has no declaration - an "
                "absent declaration is a missing statement, not a pass" % name], []
    pairs = entry["pairs"] or []
    if not pairs:
        if not entry.get("no_pairs_reason"):
            return ["%s: declares no pairs and gives no reason; say why there is nothing to pair"
                    % name], []
        return [], []
    if not os.path.isdir(clone):
        return [], ["%s: no clone at %s, so the last landing could not be read" % (name, clone)]
    changed = changed_files(clone)
    if changed is None:
        return [], ["%s: %s is not a git checkout this guard could read" % (name, clone)]
    failures = []
    for pair in pairs:
        sources = pair.get("source") or []
        artifact = pair.get("artifact")
        writer = pair.get("writer", "its writer")
        if not artifact or not sources:
            failures.append("%s: a pair has no source or no artifact: %r" % (name, pair))
            continue
        moved = [p for p in changed if matches(p, sources)]
        if moved and artifact not in changed:
            failures.append("%s: %s did not move with %s; run %s in the same landing"
                            % (name, artifact, moved[0], writer))
    watched = entry.get("watched") or []
    for path in changed:
        if not matches(path, watched):
            continue
        covered = any(matches(path, pair.get("source") or []) or path == pair.get("artifact")
                      for pair in pairs)
        if not covered:
            failures.append("%s: %s moved and no pair declares it; add it to land.json with its "
                            "artifact and writer" % (name, path))
    return failures, []


def run(directory: str | None = None) -> int:
    path = os.path.join(directory, "land.json") if directory else LAND
    try:
        document = json.load(open(path))
    except FileNotFoundError:
        print("FAIL no land.json at %s: nothing declares a pair" % path, file=sys.stderr)
        return 1
    except json.JSONDecodeError as error:
        print("FAIL land.json is not JSON: %s" % error, file=sys.stderr)
        return 1
    repos = document.get("repos")
    if not isinstance(repos, dict) or not repos:
        print("FAIL land.json names no repositories", file=sys.stderr)
        return 1
    failures, undecided, paired = [], [], 0
    for name in sorted(repos):
        entry = repos[name]
        if not isinstance(entry, dict):
            failures.append("%s: land.json entry is not an object" % name)
            continue
        if entry.get("pairs"):
            paired += 1
        clone = os.path.join(directory or CLONES, name) if directory else os.path.join(CLONES, name)
        found, could_not = check_repo(name, entry, clone)
        failures.extend(found)
        undecided.extend(could_not)
    for line in failures:
        print("FAIL %s" % line, file=sys.stderr)
    for line in undecided:
        print("cannot-decide %s" % line, file=sys.stderr)
    if failures:
        print("%d refusal(s) across %d repositories, %d declaring a pair"
              % (len(failures), len(repos), paired), file=sys.stderr)
        return 1
    if undecided:
        print("%d repository(ies) could not be read; %d declaring a pair" % (len(undecided), paired))
        return 3
    print("ok   %d repositories read, %d declaring a source -> artifact pair, every pair moved "
          "together in the last landing" % (len(repos), paired))
    return 0


def _git(repo: str, *args: str) -> None:
    subprocess.run(["git", "-C", repo, *args], check=True, capture_output=True, text=True)


def _commit(repo: str, message: str, files: dict) -> None:
    for name, body in files.items():
        full = os.path.join(repo, name)
        os.makedirs(os.path.dirname(full), exist_ok=True) if os.path.dirname(full) else None
        with open(full, "w") as handle:
            handle.write(body)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", message)


def self_test() -> int:
    """Both directions, on a throwaway repository: source alone is refused, both moved passes."""
    document = {"repos": {
        "demo": {"watched": ["loghawk/**", "rules/**", "docs/**"],
                 "pairs": [{"source": ["loghawk/**", "rules/**"], "artifact": "engine-bundle.json",
                            "writer": "scripts/bundle_engine.py"},
                           {"source": ["docs/**"], "artifact": "docs/build.json",
                            "writer": "scripts/build_stamp.py"}]},
        "declared": {"pairs": [], "no_pairs_reason": "nothing derived"}}}
    with tempfile.TemporaryDirectory() as scratch:
        repo = os.path.join(scratch, "demo")
        os.makedirs(repo)
        _git(repo, "init", "-q")
        _git(repo, "config", "user.name", "self test")
        _git(repo, "config", "user.email", "self-test@example.com")
        _commit(repo, "one", {"loghawk/engine.py": "engine\n", "rules/rules.json": "rules\n",
                              "engine-bundle.json": "bundle v1\n", "docs/index.html": "a\n",
                              "docs/build.json": "record v1\n",
                              "scripts/build_stamp.py": "stamp\n"})
        with open(os.path.join(scratch, "land.json"), "w") as handle:
            json.dump(document, handle)
        cases = []
        # Each case is committed and read straight away: the guard answers about the last landing,
        # so building all the commits first would measure only the final one.
        _commit(repo, "two", {"loghawk/engine.py": "engine 2\n"})
        cases.append(("a source alone is refused", run(directory=scratch), 1))
        _commit(repo, "three", {"engine-bundle.json": "bundle v2\n"})
        cases.append(("both moved passes", run(directory=scratch), 0))
        _commit(repo, "four", {"docs/other.html": "b\n"})
        cases.append(("a watched file no pair declares is refused", run(directory=scratch), 1))
        # An absent pairs key is a missing declaration, not a statement that there is nothing.
        document["repos"]["bare"] = {}
        with open(os.path.join(scratch, "land.json"), "w") as handle:
            json.dump(document, handle)
        cases.append(("a repository with no pairs key is refused", run(directory=scratch), 1))
        document["repos"]["quiet"] = {"pairs": []}
        with open(os.path.join(scratch, "land.json"), "w") as handle:
            json.dump(document, handle)
        cases.append(("an empty pair list with no reason is refused", run(directory=scratch), 1))
        failed = 0
        for label, got, expected in cases:
            if got != expected:
                print("FAIL self-test: %s exited %d, expected %d" % (label, got, expected),
                      file=sys.stderr)
                failed += 1
        if failed:
            return 1
        print("ok   self-test: %d case(s) proved - a source alone is refused, both moved passes, a "
              "watched file no pair declares is refused, a missing declaration is refused, and an "
              "empty pair list with no reason is refused" % len(cases))
        return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    return self_test() if args.self_test else run()


if __name__ == "__main__":
    raise SystemExit(main())
