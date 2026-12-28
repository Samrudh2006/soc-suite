#!/usr/bin/env python3
"""Ask whether a pinned figure still describes the code at HEAD.

Every row on the hub says "pinned <sha>", which is honest about where the number came
from and is only half of what a reader needs. If the file the figure was read out of
has changed since the pin, the number may no longer describe the tool, and nothing on
the hub says so. This check answers that question for each tool.

    python3 scripts/check_pins.py --repos-dir ..            # read the clones as they are
    python3 scripts/check_pins.py --repos-dir .. --fetch    # fetch origin first

Drift is not the same as staleness. A repository can be fifty commits ahead of a pin
while the pinned file is byte-identical, and then the figure still describes the code.
A changed file is not staleness either: an owner can edit prose and move the file
without moving a number. So the failing condition is narrow - the row is stale when the
pinned file is gone at HEAD, or when a value the row shows is no longer in the copy at
HEAD. Exit 0 when nothing is stale, 1 when something is, 2 when nothing could be looked
at, because "cannot look" must never read as "looked and found nothing".
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIGURES = ROOT / "figures.json"


def git(local: str, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", local, *args], capture_output=True, text=True)


def head_of(local: str) -> str | None:
    """The branch the row's pin should be compared against."""
    for ref in ("refs/remotes/origin/main", "refs/remotes/origin/master", "HEAD"):
        out = git(local, "rev-parse", "--verify", "--quiet", ref + "^{commit}")
        if out.returncode == 0 and out.stdout.strip():
            return out.stdout.strip()
    return None


def inspect(tool: str, spec: dict, repos_dir: str, do_fetch: bool) -> dict:
    """One row's answer: current, moved, off-branch, or cannot look."""
    src = spec["source"]
    name = src["repo"].split("/")[1]
    local = os.path.join(repos_dir, name)
    row = {"tool": tool, "repo": src["repo"], "pinned": src["commit"], "path": src["path"]}

    if not os.path.isdir(local):
        return {**row, "state": "cannot-look", "why": f"no clone at {local}"}
    if do_fetch:
        git(local, "fetch", "--quiet", "origin")
    if git(local, "cat-file", "-e", f"{src['commit']}^{{commit}}").returncode != 0:
        return {**row, "state": "cannot-look", "why": f"pinned commit {src['commit']} not in the clone"}

    head = head_of(local)
    if not head:
        return {**row, "state": "cannot-look", "why": "no HEAD to compare against"}
    row["head"] = head[:7]
    if head.startswith(src["commit"]) or src["commit"].startswith(head[:7]):
        return {**row, "state": "current"}

    on_branch = git(local, "merge-base", "--is-ancestor", src["commit"], head).returncode == 0
    behind = git(local, "rev-list", "--count", f"{src['commit']}..{head}")
    row["behind"] = int(behind.stdout.strip()) if behind.returncode == 0 and behind.stdout.strip() else None
    if not on_branch:
        return {**row, "state": "off-branch",
                "why": f"{src['commit']} is not an ancestor of {head[:7]}"}

    diff = git(local, "diff", "--quiet", src["commit"], head, "--", src["path"])
    if diff.returncode == 0:
        return {**row, "state": "current-file"}
    if diff.returncode != 1:
        return {**row, "state": "cannot-look", "why": f"git diff failed: {diff.stderr.strip()}"}

    # The file changed. That alone does not make the row wrong - an owner editing
    # prose moves the file without moving a number. The row is stale when the file
    # is gone at HEAD, or when a value the row shows is no longer in it.
    shown = git(local, "show", f"{head}:{src['path']}")
    if shown.returncode != 0:
        return {**row, "state": "stale", "why": f"{src['path']} is gone at {head[:7]}"}
    missing = [p for p in (spec.get("probe") or []) if p not in shown.stdout]
    if missing:
        return {**row, "state": "stale",
                "why": f"{src['path']} at {head[:7]} no longer shows {', '.join(map(repr, missing))}"}
    probes = len(spec.get("probe") or [])
    if not probes:
        # Saying "every shown value is still in it" with no recorded value would be a
        # claim the check did not make. Eight tools were in this state tonight, and two
        # of them had moved a number while the summary line implied otherwise.
        return {**row, "state": "moved-unchecked",
                "why": f"{src['path']} changed and no value is recorded to check it against"}
    return {**row, "state": "moved", "probes": probes}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--repos-dir", default=str(ROOT.parent),
                    help="directory holding one clone per tool (default: the hub's parent)")
    ap.add_argument("--fetch", action="store_true", help="git fetch origin before comparing")
    ap.add_argument("--figures", default=str(FIGURES),
                    help="figures.json to read the pins out of (default: the hub's own)")
    ap.add_argument("--json", action="store_true", help="machine-readable rows")
    args = ap.parse_args(argv)

    tools = json.loads(Path(args.figures).read_text(encoding="utf-8"))["tools"]
    rows = [inspect(tool, spec, args.repos_dir, args.fetch) for tool, spec in tools.items()]

    moved = [r for r in rows if r["state"] == "moved"]
    stale = [r for r in rows if r["state"] == "stale"]
    unchecked = [r for r in rows if r["state"] == "moved-unchecked"]
    off = [r for r in rows if r["state"] == "off-branch"]
    blind = [r for r in rows if r["state"] == "cannot-look"]
    looked = len(rows) - len(blind)

    if args.json:
        print(json.dumps({"rows": rows, "stale": len(stale), "moved": len(moved),
                          "moved_unchecked": len(unchecked), "off_branch": len(off),
                          "cannot_look": len(blind), "looked": looked}, indent=1))
    else:
        width = max(len(r["tool"]) for r in rows)
        for r in rows:
            behind = "" if r.get("behind") is None else f"{r['behind']} behind"
            note = {"current": "at HEAD",
                    "current-file": f"{behind}, source file unchanged",
                    "moved": f"{behind}, file moved, {r.get('probes', 0)} shown value(s) still in it",
                    "moved-unchecked": f"{behind}, file moved, NO VALUE RECORDED to check",
                    "stale": f"{behind}, STALE: {r.get('why', '')}",
                    "off-branch": r.get("why", "off branch"),
                    "cannot-look": r.get("why", "")}[r["state"]]
            print(f"{r['tool']:<{width}}  {r['pinned']}  {r.get('head', '?'):<8}  {note}")
        print()
        print(f"{looked} of {len(rows)} tools looked at; {len(stale)} stale, {len(moved)} file(s) "
              f"moved with the shown values still in them, {len(unchecked)} moved with no value "
              f"recorded to check, {len(off)} pin(s) off the branch, {len(blind)} could not be "
              f"looked at")

    for r in stale:
        print(f"STALE   {r['repo']}: {r['why']}; the row's figure came from the pinned copy, so "
              f"re-pin it or say on the row that it has moved.", file=sys.stderr)
    for r in unchecked:
        print(f"UNCHECKED {r['repo']}: {r['why']}. Record a probe value for this row or it cannot "
              f"be checked at HEAD.", file=sys.stderr)
    for r in moved:
        print(f"MOVED   {r['repo']}: {r['path']} changed between {r['pinned']} and {r['head']}, "
              f"and every value the row shows is still in the new copy - drift to re-pin, not a "
              f"wrong number.", file=sys.stderr)
    for r in off:
        print(f"OFF     {r['repo']}: {r['why']}; a clone cannot reach the pin from the branch, "
              f"so the row cites a commit main does not carry.", file=sys.stderr)
    for r in blind:
        print(f"BLIND   {r['tool']}: {r['why']}", file=sys.stderr)

    if stale or off:
        return 1
    if not looked:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
