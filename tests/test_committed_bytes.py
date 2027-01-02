"""A committed blob that is not the worktree's bytes, proven by planting one.

Ported from ioctrace, where it refused three zero-filled blobs in one landing on 2027-01-02. The
fault is planted the way it can actually fail: a correct file, staged correctly, then the staged
blob corrupted by hand so the index and the worktree disagree. A check tested only against a
correct tree has proved it passes, which is not the same thing.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GUARD = os.path.join(ROOT, "scripts", "check_committed_bytes.py")


def _repo(tmp_path, corrupt: bool):
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    shutil.copyfile(GUARD, repo / "scripts" / "check_committed_bytes.py")
    (repo / "FACTS.md").write_text("real content\n", encoding="utf-8")
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "FACTS.md"], check=True)
    if corrupt:
        nul = subprocess.run(["git", "-C", str(repo), "hash-object", "-w", "--stdin"],
                             input="\0" * 13, capture_output=True, text=True).stdout.strip()
        subprocess.run(["git", "-C", str(repo), "update-index", "--cacheinfo",
                        "100644,%s,FACTS.md" % nul], check=True)
    return subprocess.run([sys.executable, str(repo / "scripts" / "check_committed_bytes.py")],
                          cwd=str(repo), capture_output=True, text=True)


def test_a_zero_filled_staged_blob_is_refused(tmp_path) -> None:
    done = _repo(tmp_path, corrupt=True)
    assert done.returncode == 1, done.stdout + done.stderr
    said = done.stdout + done.stderr
    assert "zero bytes" in said, said
    assert "FACTS.md" in said, said


def test_a_correct_tree_passes(tmp_path) -> None:
    done = _repo(tmp_path, corrupt=False)
    assert done.returncode == 0, done.stdout + done.stderr
