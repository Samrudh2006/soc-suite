"""The worker's per-run name, proven by planting the shared one back.

The guard's own self-test proves it can see the shape it forbids. This test proves the same
thing against the real worker: it copies console/worker.js, puts the shared name back into the
copy, and requires the guard to refuse that copy. A guard run only against today's file has never
been seen to fail on the file it is guarding.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GUARD = os.path.join(ROOT, "scripts", "check_console_worker.py")
WORKER = os.path.join(ROOT, "console", "worker.js")


def run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, GUARD, *args], capture_output=True, text=True)


def test_the_worker_as_it_ships_passes() -> None:
    done = run()
    assert done.returncode == 0, done.stdout + done.stderr
    assert "ok" in done.stdout


def test_the_guard_sees_its_own_faults() -> None:
    done = run("--self-test")
    assert done.returncode == 0, done.stdout + done.stderr


def test_the_shared_name_put_back_is_refused(tmp_path) -> None:
    copy = tmp_path / "worker.js"
    shutil.copyfile(WORKER, copy)
    text = copy.read_text(encoding="utf-8")
    planted = text.replace(
        'const slot = "_hub_text_" + (++runSeq);',
        'const slot = "_hub_text";')
    assert planted != text, "the worker no longer builds its name where this test plants one"
    copy.write_text(planted, encoding="utf-8")
    done = run("--worker", str(copy))
    assert done.returncode == 1, done.stdout + done.stderr
    assert "string literal" in done.stdout


def test_a_missing_worker_is_cannot_decide(tmp_path) -> None:
    done = run("--worker", str(tmp_path / "absent.js"))
    assert done.returncode == 3, done.stdout + done.stderr
