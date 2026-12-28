"""The pin check must fail when a pinned source moves, and only then.

A guard that has only ever passed proves nothing, so each test below builds a real
repository, moves something in it, and asks the check for the answer that change
deserves.
"""

import json
import os
import subprocess
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from scripts import check_pins  # noqa: E402


def git(local, *args):
    return subprocess.run(["git", "-C", local, *args], capture_output=True, text=True, check=True)


def commit(local, text, name="bench/results.json"):
    path = os.path.join(local, name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    git(local, "add", "-A")
    git(local, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", text[:20])
    return git(local, "rev-parse", "HEAD").stdout.strip()


@pytest.fixture()
def repo(tmp_path):
    """A repository with a branch main, a pinned file, and no remote."""
    local = tmp_path / "repos" / "toolx"
    local.mkdir(parents=True)
    git(str(local), "init", "-q", "-b", "main")
    pinned = commit(str(local), '{"precision": 0.9}')
    return {"dir": str(tmp_path / "repos"), "local": str(local), "pinned": pinned}


def figures(tmp_path, repo, commit_sha, path="bench/results.json", probe=None):
    spec = {"tools": {"toolx": {"source": {"repo": "Samrudh2006/toolx", "commit": commit_sha,
                                           "path": path}, "probe": probe or []}}}
    out = tmp_path / "figures.json"
    out.write_text(json.dumps(spec), encoding="utf-8")
    return str(out)


def run(tmp_path, repo, commit_sha, path="bench/results.json", probe=None):
    argv = ["--repos-dir", repo["dir"], "--figures", figures(tmp_path, repo, commit_sha, path, probe),
            "--json"]
    return check_pins.main(argv)


def test_a_pin_at_head_passes(tmp_path, repo):
    assert run(tmp_path, repo, repo["pinned"]) == 0


def test_drift_that_does_not_touch_the_pinned_file_passes(tmp_path, repo):
    commit(repo["local"], "an unrelated change", name="README.md")
    code = run(tmp_path, repo, repo["pinned"])
    assert code == 0, "an unrelated commit does not make a pinned figure stale"


def test_a_changed_source_that_still_shows_the_value_is_drift_not_a_failure(tmp_path, repo):
    # An owner can edit the file without moving the number the row shows.
    commit(repo["local"], '{"precision": 0.9, "note": "rewritten prose"}')
    code = run(tmp_path, repo, repo["pinned"], probe=["0.9"])
    assert code == 0, "drift with the shown value still in the file must not fail"


def test_a_changed_source_that_drops_a_shown_value_fails(tmp_path, repo):
    commit(repo["local"], '{"precision": 0.5}')
    code = run(tmp_path, repo, repo["pinned"], probe=["0.9"])
    assert code == 1, "the row shows a value the file no longer carries; the check must say so"


def test_a_pin_off_the_branch_fails(tmp_path, repo):
    # Rewrite the branch so the pinned commit is no longer an ancestor.
    git(repo["local"], "checkout", "-q", "--orphan", "rewritten")
    commit(repo["local"], '{"precision": 0.9, "rewritten": true}')
    git(repo["local"], "branch", "-M", "main")
    code = run(tmp_path, repo, repo["pinned"])
    assert code == 1, "a pin main no longer carries must fail, not pass quietly"


def test_a_missing_clone_is_cannot_look_not_a_pass(tmp_path, repo):
    empty = tmp_path / "empty"
    empty.mkdir()
    out = tmp_path / "figures.json"
    out.write_text(json.dumps({"tools": {"toolx": {"source": {
        "repo": "Samrudh2006/toolx", "commit": "abc1234", "path": "bench/results.json"}}}}),
        encoding="utf-8")
    code = check_pins.main(["--repos-dir", str(empty), "--figures", str(out), "--json"])
    assert code == 2, "nothing looked at must exit 2, never 0"


def test_a_missing_pinned_path_at_head_fails(tmp_path, repo):
    os.remove(os.path.join(repo["local"], "bench/results.json"))
    commit(repo["local"], "drop the results file", name="notes.txt")
    assert run(tmp_path, repo, repo["pinned"]) == 1


def test_the_report_names_the_file_that_moved(tmp_path, repo, capsys):
    commit(repo["local"], '{"precision": 0.5}')
    run(tmp_path, repo, repo["pinned"], probe=["0.9"])
    err = capsys.readouterr().err
    assert "bench/results.json" in err and "Samrudh2006/toolx" in err
