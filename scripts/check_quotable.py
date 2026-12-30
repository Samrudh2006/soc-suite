"""A run that says it is not quotable must not become a number on the hub.

loghawk's eval/results.json carries a `quotable` field, and on 2026-12-30 the pin was carrying
a number whose own run said quotable: false - each per-suite run rewrote results.json, so every
suite after the first recorded itself as measured from an unclean tree, and the last wrote a
file that was both unquotable and a single suite. Nobody read the field, so nothing stopped it.

So this check reads the field where it lives: for every figure whose source is a JSON file at a
pinned commit, if that file states `quotable` and it is false, the figure is not publishable and
the hub fails. A source that does not state the field is not a failure - most do not, and the
check is about the ones that do.

No clone of a tool repository means the file cannot be read, which is a skip with a note rather
than a pass: the same rule as every other cross-repository check here.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
FIGURES = os.path.join(ROOT, "figures.json")


def file_at(repo: str, commit: str, path: str) -> str | None:
    result = subprocess.run(["git", "-C", repo, "show", "%s:%s" % (commit, path)],
                            capture_output=True, text=True)
    return result.stdout if result.returncode == 0 else None


def main(argv: list[str] | None = None) -> int:
    repos = os.environ.get("SOCSUITE_REPOS") or os.path.dirname(ROOT)
    figures = json.load(open(FIGURES, encoding="utf-8"))["tools"]
    unquotable, unreadable, checked = [], [], 0
    for tool, spec in sorted(figures.items()):
        for entry in spec.get("jsonld", []):
            for source in entry.get("sources", []):
                path = source.get("path", "")
                if not path.endswith(".json"):
                    continue
                directory = os.path.join(repos, source["repo"].split("/")[-1])
                if not os.path.isdir(directory):
                    unreadable.append("%s: %s" % (tool, path))
                    continue
                text = file_at(directory, source["commit"], path)
                if text is None:
                    unreadable.append("%s: %s at %s" % (tool, path, source["commit"]))
                    continue
                try:
                    data = json.loads(text)
                except ValueError:
                    unreadable.append("%s: %s is not JSON" % (tool, path))
                    continue
                if not isinstance(data, dict) or "quotable" not in data:
                    continue
                checked += 1
                if data["quotable"] is not True:
                    unquotable.append("%s: %s at %s says quotable=%r, and %r is cited from it"
                                      % (tool, path, source["commit"], data["quotable"],
                                         entry["name"]))
    for problem in unquotable:
        print("UNQUOTABLE " + problem)
    for note in sorted(set(unreadable))[:5]:
        print("note  cannot read %s, so its quotable field is unverified" % note)
    if unquotable:
        return 1
    if not checked:
        print("no cited JSON states a quotable field; nothing to hold")
        return 0
    print("soc-suite      %d cited JSON source(s) state quotable, all true"
          % checked)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
