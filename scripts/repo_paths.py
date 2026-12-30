"""Where a tool repository's clone lives, for the guards that read one.

Two guards read a sibling repository: the README row guard resolves a row's named
source, and the SVG claim guard resolves a "repo:Figure name" claim. Both looked for
the clone at os.path.dirname(ROOT)/<name>, taken from the row's own text, and both
ignored SOCSUITE_REPOS. That passed on the machine where the clones sat next to
soc-suite and failed in CI, where they are under $RUNNER_TEMP/repos - and it passed
locally only because a stale lowercase clone of PhishScope happened to be there
(2026-12-30: 23 UNOWNED rows in the build, none on the developer's machine).

So: the directory holding the clones is SOCSUITE_REPOS when it is set, else the
parent of this repository; and the name is matched case-insensitively, because the
row says "phishscope", the clone is "PhishScope", and both mean the same repository
on a case-sensitive filesystem.
"""

import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def repos_dir() -> str:
    return os.environ.get("SOCSUITE_REPOS") or os.path.dirname(ROOT)


def sibling(name: str) -> str | None:
    """The clone directory for a repository name, or None when there is none."""
    if not name:
        return None
    base = repos_dir()
    exact = os.path.join(base, name)
    if os.path.isdir(exact):
        return exact
    try:
        children = sorted(os.listdir(base))
    except OSError:
        return None
    for child in children:
        if child.lower() == name.lower() and os.path.isdir(os.path.join(base, child)):
            return os.path.join(base, child)
    return None
