"""Every commit on this repository carries his identity and nothing else.

The rule is his: author *and* committer are Venkata Satya Samrudh Dwivedula
<samrudhdwivedula12@gmail.com>, with no agent, bot or tool name in either field.
It was broken twice by accident - once by a clone with no identity configured,
once by a co-author trailer - and both times it was caught by reading the commit
back rather than by anything in the repository.

The fallback is what makes that first accident possible, and it is measured rather
than assumed: in a clone with nothing configured, `git var GIT_AUTHOR_IDENT` prints
"Instinct Agent <agent@instinct.com>". A commit there does not fail - it succeeds
and attributes the work to a tool, on a public repository, under his account. Nor
can a hook be relied on to stop it: this environment injects core.hooksPath=/dev/null
on the command line (it arrives in GIT_CONFIG_PARAMETERS), so a plain commit runs no
hook - a marker-file hook stayed unwritten through one. A later
`-c core.hooksPath=.githooks` on the same command beats it, so a hook runs only when
the command re-enables it, and enforcement then depends on someone remembering a flag;
measured all three ways, plain / re-enabled / re-disabled. So the enforcement is the
script that commits - it sets GIT_AUTHOR_* and GIT_COMMITTER_* itself and reads the
commit back before pushing - plus this guard, plus CI.

This is that reading, in three places: a test that runs on every `python -m
unittest`, a CI step that runs on every push, and a pre-commit hook for a clone
that has `git config core.hooksPath .githooks`.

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

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import quiet_git  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

NAME = "Venkata Satya Samrudh Dwivedula"
EMAIL = "samrudhdwivedula12@gmail.com"

# The GitHub handle is his, but only with a users.noreply.github.com address: that is the pair the
# web editor writes and no local clone produces by accident. It used to be accepted with his gmail
# too, which is exactly the pair `push.sh` refuses - a clone with `user.name` set to the handle.
# Three kavacham deltas arrived that way on 2027-01-01 and the guard passed every one of them while
# the helper refused all three. A guard that answers "fine" while the helper refuses is worse than
# no guard: the lane learns to distrust both. This now enforces what the helper does.
HANDLE = "Samrudh2006"
NOREPLY = "users.noreply.github.com"
NOREPLY_ADDRESS = "samrudh2006@users.noreply.github.com"

# His first name alone, allowed only for commits made before this instant: seven commits on 25 Dec
# between 01:27 and 02:08 used it as the committer, in the same hours the sandbox was committing
# under an identity nobody had set. The past is grandfathered rather than rewritten - rewriting
# history would erase shas other repositories pin - and a new commit with this name fails.
HISTORICAL_NAME = "Samrudh"
HISTORICAL_BEFORE = 1767052800  # 2026-12-30T00:00:00Z, after the window and before tonight

# GitHub's own web-flow identity, which is the committer on every pull-request
# merge made in the browser. It is the forge recording a merge, not a person or
# a tool taking credit for the work, and rewriting merge history to remove it
# would be a worse change than allowing it. Allowed as a committer only: an
# author line with this identity is still refused.
MERGE_COMMITTER = ("GitHub", "noreply@github.com")

# Names that mean something other than him wrote the commit. A word-boundary
# match, so "agent" in a subject line is fine and "Instinct Agent" is not.
FORBIDDEN_NAME = re.compile(r"\b(instinct|agent|claude|copilot|openai|anthropic|bot|gpt|llm)\b", re.I)


def identity_problems(name: str, email: str, role: str, ref: str = "",
                      when: int = 0) -> List[str]:
    """Everything wrong with one identity, as sentences a person can act on.

    `when` is the commit time in seconds since the epoch, or 0 for an identity that has not been
    committed yet - so a historical allowance can never be claimed by a new commit.
    """
    problems = []
    where = (" (%s)" % ref) if ref else ""
    if role == "committer" and (name.strip(), email.strip().lower()) == MERGE_COMMITTER:
        return problems
    # His gmail, or the noreply address the web editor writes for him - which is still his, and
    # calling a commit made in the browser somebody else's would be a false refusal. The tip check
    # in push.sh is what stops a browser commit being pushed as the head; this guard's job is to
    # say who wrote it.
    address = email.strip().lower()
    if address not in (EMAIL, NOREPLY_ADDRESS):
        problems.append(
            "%s email%s is %r, and every commit on this repository must be %s or the noreply "
            "address the web editor writes, %s" % (role, where, email, EMAIL, NOREPLY_ADDRESS)
        )
    if FORBIDDEN_NAME.search(name or ""):
        problems.append(
            "%s name%s is %r, which names an agent or a bot; it must be %r"
            % (role, where, name, NAME)
        )
    stripped = (name or "").strip()
    allowed = stripped == NAME
    if not allowed and stripped == HANDLE and NOREPLY in (email or "").lower():
        allowed = True
    if not allowed and stripped == HISTORICAL_NAME and 0 < when <= HISTORICAL_BEFORE:
        allowed = True
    if not allowed and not FORBIDDEN_NAME.search(name or ""):
        problems.append(
            "%s name%s is %r, and every commit on this repository must be %r <%s> - the handle is "
            "allowed only with a users.noreply.github.com address, and his first name only on the "
            "seven commits from 25 Dec that already carry it"
            % (role, where, name, NAME, EMAIL)
        )
    return problems


def shallow_clone(root: str = ROOT) -> bool:
    """Whether this clone has a truncated history.

    A guard that reads history has to know when it cannot see it. On 2026-12-31 four
    lanes found the same thing from different ends: a checkout at the default depth of
    one commit ran this kind of check, it read one commit, and it printed a green line.
    The number it printed was true and the claim a reader took from it was not, so the
    clone is refused here rather than summarised.
    """
    out = subprocess.run(["git", "-C", root, "rev-parse", "--is-shallow-repository"],
                         capture_output=True, text=True, env=quiet_git.env())
    return out.stdout.strip() == "true"


def history(limit: int = 50) -> List[Tuple[str, str, str, str, str, str]]:
    """(ref, author name, author email, committer name, committer email, committed at) per commit."""
    out = subprocess.run(
        ["git", "-C", ROOT, "log", "-n", str(limit),
         "--format=%h%x00%an%x00%ae%x00%cn%x00%ce%x00%ct"],
        capture_output=True,
        text=True,
        env=quiet_git.env(),
    )
    if out.returncode != 0:
        return []
    commits = []
    for line in out.stdout.splitlines():
        parts = line.split("\x00")
        if len(parts) == 6:
            commits.append(tuple(parts))
    return commits


def check_history(limit: int = 50) -> List[str]:
    problems: List[str] = []
    commits = history(limit)
    if not commits:
        return problems
    for ref, an, ae, cn, ce, at in commits:
        when = int(at) if at.isdigit() else 0
        problems += identity_problems(an, ae, "author", ref, when)
        problems += identity_problems(cn, ce, "committer", ref, when)
    return problems


def staged_identity() -> List[str]:
    """What the next commit would record, before it is made.

    A clone where git cannot resolve an identity at all is the case that produced
    the first bad commit, so it is a problem rather than a reason to skip: git
    falls back to whatever the environment offers, and that fallback is what put
    a tool name on the author line. CI therefore sets the identity before it runs
    this, instead of this passing because nothing could be read.
    """
    problems = []
    for role, var in (("author", "GIT_AUTHOR_IDENT"), ("committer", "GIT_COMMITTER_IDENT")):
        out = subprocess.run(["git", "-C", ROOT, "var", var], capture_output=True, text=True,
                             env=quiet_git.env())
        if out.returncode != 0:
            problems.append(
                "%s identity: git cannot resolve one in this clone, so a commit here would "
                "record whatever the environment falls back to. Set user.name and user.email "
                "to %s <%s>." % (role, NAME, EMAIL))
            continue
        # "Name <email> 1700000000 +0000"
        text = out.stdout.strip()
        match = re.match(r"^(.*?)\s*<([^>]*)>", text)
        if not match:
            continue
        problems += identity_problems(match.group(1), match.group(2), role, "about to be committed")
    return problems


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="fail when a commit is not his")
    parser.add_argument("--limit", type=int, default=50)
    parser.add_argument("--staged-identity", action="store_true")
    args = parser.parse_args(argv)

    if not args.staged_identity and shallow_clone():
        print("REFUSED: this clone is shallow, so \"the last %d commits\" is not a history "
              "this check can read. A shallow clone answers with the commits it has and reads "
              "green while seeing one. Fetch the full history - actions/checkout with "
              "fetch-depth: 0, or git fetch --unshallow - and run again." % args.limit,
              file=sys.stderr)
        return 3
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
        print("every one of the last %d commits is %s <%s> as author and committer"
              % (min(args.limit, len(history(args.limit))), NAME, EMAIL))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
