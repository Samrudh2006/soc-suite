#!/usr/bin/env python3
"""The record a page serves names a commit one behind its tree, and only one.

A file cannot contain the commit that contains it, so every page that serves a build record names
the commit before the deployed one: chainfish served 6f51220 while its tree was d08c0e9, and
ganana serves 0dc1587 while its tree is 89476d7. That is correct, and the only difference between
the two commits is the record itself. The wrong fix is to amend after landing, which puts a sha on
main that no gate judged. The checkable form is a comparison:

  * the served record's commit is an ancestor of the deployed commit, and
  * the diff between them is the record file and nothing else.

A record naming a commit two pages behind fails the diff test; a one-behind-by-construction passes
on the file list. That is the difference between a rule that is checkable and a rule every lane
quietly exempts itself from.

A tool that serves no record is a note, not a failure: thirteen of sixteen do today, and failing
them here would make this guard the reason nobody adopts the standard. A tool whose clone is
missing is a refusal (exit 3), because a comparison that could not be made has not passed.

    python3 scripts/check_served_records.py
"""

from __future__ import annotations

import datetime
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIGURES = os.path.join(ROOT, "figures.json")
REPOS = os.environ.get("SOCSUITE_REPOS") or os.path.dirname(ROOT)
EXCEPTIONS = os.path.join(ROOT, "scripts", "served_record_exceptions.json")
OWNER = re.compile(r"^agent-[0-9A-Za-z]{20,}$")
SITE = "https://samrudh2006.github.io"
RECORD_NAMES = ("build.json",)
COMMIT_KEYS = ("commit", "sha", "build", "generated_from_commit")


def served(repo: str) -> dict | None:
    """The record the tool's Pages site serves now, or None when it serves none."""
    name = repo.split("/")[-1]
    url = "%s/%s/build.json?cb=%d" % (SITE, name, time.time_ns())
    request = urllib.request.Request(url, headers={
        "User-Agent": "soc-suite-served-records", "Cache-Control": "no-cache", "Pragma": "no-cache"})
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            return json.loads(response.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise
    except (urllib.error.URLError, OSError, ValueError):
        return None


def clone(repo: str) -> str:
    path = os.path.join(REPOS, repo.split("/")[-1])
    if os.path.isdir(path):
        return path
    try:
        for name in sorted(os.listdir(REPOS)):
            if name.lower() == repo.split("/")[-1].lower():
                return os.path.join(REPOS, name)
    except OSError:
        pass
    return ""


def git(repo: str, *args: str) -> tuple:
    done = subprocess.run(["git", "-C", repo] + list(args), capture_output=True, text=True)
    return done.returncode, done.stdout.strip()


def verdict(record: dict, repo: str, fetch: bool = True) -> tuple:
    """(problem, note) for one served record against its clone.

    The clone is fetched first, because a stale origin/main reports a served record as "from
    another history" when the only thing out of date is the clone - the same fault that made a
    stale /tmp/pramana report a good pin as unreachable on 2027-01-01.
    """
    if fetch:
        code, _ = git(repo, "fetch", "--quiet", "origin")
        if code != 0:
            return "", "origin could not be fetched in %s" % repo
    named = ""
    for key in COMMIT_KEYS:
        if isinstance(record.get(key), str) and record[key].strip():
            named = record[key].strip()
            break
    if not named:
        return ("names no commit under any of %s, so a reader cannot say which build it is"
                % ", ".join(COMMIT_KEYS), "")
    head_code, head = git(repo, "rev-parse", "origin/main")
    if head_code != 0 or not head:
        return "", "cannot read origin/main in %s" % repo
    code, _ = git(repo, "merge-base", "--is-ancestor", named, head)
    if code != 0:
        return ("names %s, which is not an ancestor of the deployed %s: the record is from another "
                "history" % (named[:7], head[:7]), "")
    code, changed = git(repo, "diff", "--name-only", named, head)
    if code != 0:
        return "", "cannot diff %s against %s in %s" % (named[:7], head[:7], repo)
    files = [line.strip() for line in changed.splitlines() if line.strip()]
    other = [f for f in files if os.path.basename(f) not in RECORD_NAMES]
    if other:
        return ("names %s and the deployed %s differs in %s as well as the record, so the record "
                "describes a tree that was never deployed"
                % (named[:7], head[:7], ", ".join(other[:5])), "")
    return "", ""


def exceptions() -> tuple:
    """(entries, problems): the deferred tools, each with a reason, an owner and a review date."""
    try:
        entries = json.load(open(EXCEPTIONS, encoding="utf-8"))
    except OSError:
        return {}, []
    except ValueError as exc:
        return {}, ["%s is not valid JSON (%s), so nothing here can be called deferred"
                    % (os.path.basename(EXCEPTIONS), exc)]
    problems = []
    for tool, entry in sorted(entries.items()):
        if tool.startswith("_"):
            continue
        for field in ("reason", "owner_agent", "review_by"):
            if not str(entry.get(field, "")).strip():
                problems.append("%s: the exception has no %s, so it is a note with extra steps"
                                % (tool, field))
        if entry.get("owner_agent") and not OWNER.match(str(entry["owner_agent"])):
            problems.append("%s: the exception's owner_agent %r is not an agent id, so nobody owns "
                            "the work" % (tool, entry["owner_agent"]))
        try:
            datetime.date.fromisoformat(str(entry.get("review_by", "")))
        except ValueError:
            problems.append("%s: the exception's review_by is not a date, so it never comes up for "
                            "review" % tool)
    return {k: v for k, v in entries.items() if not k.startswith("_")}, problems


def expired(entry: dict, today: datetime.date) -> bool:
    """Is this exception past its review date? An undated one is treated as expired."""
    try:
        return datetime.date.fromisoformat(str(entry.get("review_by", ""))) < today
    except ValueError:
        return True


def stale(owing: set, deferred: dict) -> list:
    """Exceptions for tools that no longer fail. A waiver that outlives its fault hides the next one."""
    return sorted(tool for tool in deferred if tool not in owing)


def main() -> int:
    tools = json.load(open(FIGURES, encoding="utf-8"))["tools"]
    deferred, problems = exceptions()
    problems = list(problems)
    undecided, served_count, silent, owing = [], 0, [], []
    for tool, spec in sorted(tools.items()):
        repo = (spec.get("source") or {}).get("repo", "")
        if not repo:
            continue
        try:
            record = served(repo)
        except Exception as exc:                     # a fetch that answered something unexpected
            undecided.append("%s: the record could not be read (%s)" % (tool, type(exc).__name__))
            continue
        if record is None:
            silent.append(tool)
            owing.append((tool, "serves no build record"))
            continue
        served_count += 1
        path = clone(repo)
        if not path:
            undecided.append("%s serves a record and no clone of it is under %s" % (tool, REPOS))
            continue
        problem, note = verdict(record, path)
        if problem:
            owing.append((tool, problem))
        elif note:
            undecided.append("%s: %s" % (tool, note))
    today = datetime.date.today()
    for tool, problem in owing:
        entry = deferred.get(tool)
        if not entry:
            problems.append("%s: %s" % (tool, problem))
            continue
        due = datetime.date.fromisoformat(str(entry.get("review_by", ""))) if not expired(entry, today) else None
        if due is None:
            problems.append("%s: the exception expired on %s and the fault is still here: %s"
                            % (tool, entry.get("review_by", "?"), problem))
            continue
        print("deferred %-14s %s; owner %s (%s); review by %s"
              % (tool, entry.get("reason", ""), entry.get("owner_agent", ""),
                 entry.get("lane", "lane not named"), due.isoformat()))
    owing_tools = {tool for tool, _ in owing}
    for tool in stale(owing_tools, deferred):
        if not any(p.startswith(tool + ":") for p in problems):
            problems.append("%s: the exception is stale - this tool passes now, so delete the "
                            "entry rather than leaving a waiver that outlives its fault" % tool)
    for problem in problems:
        print("FAIL " + problem, file=sys.stderr)
    for note in undecided:
        print("cannot decide: " + note, file=sys.stderr)
    print("%d served record(s) checked: the named commit is an ancestor of the deployed one and "
          "the diff is the record alone; %d tool(s) serve no record" % (served_count, len(silent)))
    if problems:
        return 1
    if undecided:
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
