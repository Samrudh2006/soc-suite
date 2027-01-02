"""The full gate's survival is a check, not a comment.

A comment at the top of fast-gate.yml says the fast gate must never be cited as a reason to drop the
full gate, and a comment can be deleted. This asserts the mechanical rule and that the rule can
fail: a tree whose only workflow is the fast gate is refused.
"""
from __future__ import annotations

import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(ROOT, "scripts", "check_full_gate_survives.py")


def test_the_rule_can_fail() -> None:
    done = subprocess.run([sys.executable, TOOL, "--self-test"], capture_output=True, text=True)
    assert done.returncode == 0, done.stdout + done.stderr
    assert done.stdout.count("self-test ok") == 2, done.stdout


def test_this_repository_still_runs_the_full_gate() -> None:
    done = subprocess.run([sys.executable, TOOL], capture_output=True, text=True)
    assert done.returncode == 0, done.stdout + done.stderr
    assert "the fast gate is not the only one" in done.stdout
