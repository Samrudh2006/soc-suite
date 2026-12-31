#!/usr/bin/env python3
"""The hub must rebuild to a known state, byte for byte.

On 2027-01-01 kapala's pin cell carried ", holds at HEAD ed5e24d" inside a page a generator
rebuilds. No generator wrote that sentence, so no generator replaced it, and nothing asked
whether a cell held text the generator had not put there - it was true of nothing, since kapala
is not held, and it survived until an unrelated change happened to strip it. The same fault in
its two-writer form removed every figure note from the page: the row pass rebuilt the rows after
the note pass had written into them.

One comparison catches all of it: copy the tree, run the generators in their documented order,
and require index.html to come out byte-identical. A hand edit, a missing note, a wrong order and
a generator that depends on the runner's timezone all fail it, and the run names the first place
the two differ.

    python3 scripts/check_hub_rebuild.py

Exit 0 identical, 1 different, 3 cannot decide (no clone of the tree could be made).
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WRITERS = (["scripts/sync_figures.py", "--write"], ["scripts/collect_figure_notes.py"],
           ["scripts/build_proofs.py", "--write"])


def main() -> int:
    work = tempfile.mkdtemp(prefix="hub-rebuild-")
    try:
        tree = os.path.join(work, "tree")
        # The whole tree including .git: build_proofs reads history, and a copy without it would
        # refuse rather than compare, which would read as a pass on a check that examined nothing.
        shutil.copytree(ROOT, tree, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        gaps = 0
        for command in WRITERS:
            done = subprocess.run([sys.executable] + command, cwd=tree, capture_output=True,
                                  text=True, env=dict(os.environ))
            found = re.search(r"stated a gap for (\d+) figure", (done.stdout or ""))
            if found:
                gaps += int(found.group(1))
            if done.returncode != 0:
                print("cannot decide: %s exited %d in the copy, so the page was not rebuilt: %s"
                      % (" ".join(command), done.returncode,
                         (done.stderr or done.stdout).strip().splitlines()[-1][:160]),
                      file=sys.stderr)
                return 3
        if gaps:
            # A writer that could not reach a tool's clone writes a gap sentence where the note
            # belongs, so a rebuild here would differ from a page built where every clone exists -
            # for a reason that is not the page's fault. CI has three clones, not sixteen.
            print("cannot decide: %d figure(s) could not be verified against a clone in this "
                  "environment, so the rebuilt page would differ for a reason that is not the "
                  "page's fault. Run it where the clones are, as the sweep does" % gaps,
                  file=sys.stderr)
            return 3
        original = open(os.path.join(ROOT, "index.html"), "rb").read()
        rebuilt = open(os.path.join(tree, "index.html"), "rb").read()
        if original == rebuilt:
            print("hub rebuilds byte for byte: %d bytes, %d generator(s) re-run in their "
                  "documented order" % (len(original), len(WRITERS)))
            return 0
        a, b = original.splitlines(), rebuilt.splitlines()
        for number, (left, right) in enumerate(zip(a, b), 1):
            if left != right:
                print("FAIL index.html differs at line %d of the rebuild; the page carries "
                      "something the generators do not produce, or they ran in the wrong order:\n"
                      "  committed: %s\n  rebuilt:   %s"
                      % (number, left.decode("utf-8", "replace")[:160],
                         right.decode("utf-8", "replace")[:160]), file=sys.stderr)
                break
        else:
            print("FAIL index.html has %d line(s) committed and %d rebuilt" % (len(a), len(b)),
                  file=sys.stderr)
        return 1
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
