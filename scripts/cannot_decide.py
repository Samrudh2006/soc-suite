"""The third outcome: a guard that could not look, and says so with exit code 3.

The fleet rule is one line long: a guard that cannot look returns 3 - cannot-decide - and only a
guard that looked and found the fault is red. bench/sweep_instruments.py measured which guards here
followed it on 2027-01-02, and seven of them returned 1 with an instrument taken away, which reports
a fault that is not there.

This module is the shared answer, so the wording and the code are the same in every guard that uses
it. It covers the instrument every one of those seven shared: git. A guard whose instrument is
something else - a browser, a network, the corpus - prints its own CANNOT CHECK line and returns 3
in place, the way check_report_layout and check_live already did.
"""
from __future__ import annotations

import subprocess
import sys


def git_unavailable(root) -> str:
    """The reason git cannot answer here, or an empty string when it can."""
    out = subprocess.run(["git", "-C", str(root), "rev-parse", "--verify", "HEAD"],
                         capture_output=True, encoding="utf-8", errors="replace")
    if out.returncode == 0:
        return ""
    reason = (out.stderr or out.stdout or "").strip().splitlines()
    return reason[0] if reason else "git could not answer"


def cannot_check(what: str, why: str, how: str) -> int:
    """Print the sentence the fleet rule asks for and return 3. Callers return this value."""
    print("CANNOT CHECK: %s (%s), so %s. %s" % (what, why, "nothing could be checked", how),
          file=sys.stderr)
    return 3
