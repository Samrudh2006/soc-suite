"""Every commit on this repository carries his identity and nothing else.

The rule is his: author *and* committer are his, with no agent, bot or tool name
in either field. This is the same check the loghawk repository runs, with one
difference: loghawk's history is all under his full name, while this repository
has always been committed under his GitHub handle, so both of his names are
accepted. The email is the part that has to match exactly, because that is what
GitHub attributes a commit by.

    python scripts/check_commit_identity.py                  # the last 50 commits
    python scripts/check_commit_identity.py --limit 500      # a longer history
    python scripts/check_commit_identity.py --staged-identity # what a commit would use now
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from typing import List, Tuple

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

NAME = "Venkata Satya Samrudh Dwivedula"
ALSO_ALLOWED_NAMES = {NAME, "Samrudh2006"}
EMAIL = "samrudhdwivedula12@gmail.com"

# GitHub's own web-flow identity, which is the committer on a pull-request merge
# made in the browser. It is the forge recording a merge, not a person or a tool
# taking credit for the work. Allowed as a committer only.
MERGE_COMMITTER = ("GitHub", "noreply@github.com")

# Names that mean something other than him wrote the commit.
FORBIDDEN_NAME = re.compile(r"\b(instinct|agent|claude|copilot|openai|anthropic|bot|gpt|llm)\b", re.I)


def identity_problems(name: str, email: str, role: str, ref: str = "") -> List[str]:
    """Everything wrong with one identity, as sentences a person can act on."""
    problems = []
    where = (" (%s)" % ref) if ref else ""
    if role == "committer" and (name.strip(), email.strip().lower()) == MERGE_COMMITTER:
        return problems
    if email.strip().lower() != EMAIL:
        problems.append(
            "%s email%s is %r, and every commit on this repository must be %s"
            % (role, where, email, EMAIL)
        )
    if FORBIDDEN_NAME.search(name or ""):
        problems.append(
            "%s name%s is %r, which names an agent or a bot; it must be his"
            % (role, where, name)
        )
    elif (name or "").strip() not in ALSO_ALLOWED_NAMES:
        problems.append(
            "%s name%s is %r, and every commit on this repository must be one of %s"
            % (role, where, name, " or ".join(repr(allowed) for allowed in sorted(ALSO_ALLOWED_NAMES)))
        )
    return problems


def history(limit: int = 50) -> List[Tuple[str, str, str, str, str]]:
    """(ref, author name, author email, committer name, committer email) per commit."""
    out = subprocess.run(
        ["git", "-C", ROOT, "log", "-n", str(limit), "--format=%h%x00%an%x00%ae%x00%cn%x00%ce"],
        capture_output=True,
        text=True,
    )
    if out.returncode != 0:
        return []
    commits = []
    for line in out.stdout.splitlines():
        parts = line.split("\x00")
        if len(parts) == 5:
            commits.append(tuple(parts))
    return commits


def check_history(limit: int = 50) -> List[str]:
    problems: List[str] = []
    for ref, an, ae, cn, ce in history(limit):
        problems += identity_problems(an, ae, "author", ref)
        problems += identity_problems(cn, ce, "committer", ref)
    return problems


def staged_identity() -> List[str]:
    """What the next commit would record, before it is made."""
    problems = []
    for role, var in (("author", "GIT_AUTHOR_IDENT"), ("committer", "GIT_COMMITTER_IDENT")):
        out = subprocess.run(["git", "-C", ROOT, "var", var], capture_output=True, text=True)
        if out.returncode != 0:
            continue
        match = re.match(r"^(.*?)\s*<([^>]*)>", out.stdout.strip())
        if not match:
            continue
        problems += identity_problems(match.group(1), match.group(2), role, "about to be committed")
    return problems


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="fail when a commit is not his")
    parser.add_argument("--limit", type=int, default=50)
    parser.add_argument("--staged-identity", action="store_true")
    args = parser.parse_args(argv)

    problems = staged_identity() if args.staged_identity else check_history(args.limit)
    if problems:
        for problem in problems:
            print("FAIL: %s" % problem, file=sys.stderr)
        if args.staged_identity:
            print("\nSet it before committing:\n  git config user.name \"%s\"\n  git config user.email %s"
                  % (NAME, EMAIL), file=sys.stderr)
        return 1
    if args.staged_identity:
        print("identity ok: %s <%s>" % (NAME, EMAIL))
    else:
        print("every one of the last %d commits is his, as author and committer"
              % min(args.limit, len(history(args.limit))))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
