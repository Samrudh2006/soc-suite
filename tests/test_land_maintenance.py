"""A landing must not race a background repack.

dangle measured a pack read while a repack was writing it on 2027-01-01 ("file is not a GIT
packfile"). The landing completed and git fsck was clean, which is why this is a rule: the
damage a pack read during a repack can leave is invisible to the checks that would look at it.
"""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "scripts"))

import land  # noqa: E402


def repo(tmp_path):
    path = tmp_path / "clone"
    path.mkdir()
    subprocess.run(["git", "-C", str(path), "init", "-q"], check=True)
    return str(path)


def read(path, key):
    return subprocess.run(["git", "-C", path, "config", "--get", key],
                          capture_output=True, text=True).stdout.strip()


def test_both_keys_are_set_and_read_back(tmp_path):
    path = repo(tmp_path)
    assert land.quiet_maintenance(path) == ["gc.auto=0", "maintenance.auto=false"]
    assert read(path, "gc.auto") == "0"
    assert read(path, "maintenance.auto") == "false"


def test_a_clone_that_already_said_zero_is_left_at_zero(tmp_path):
    path = repo(tmp_path)
    subprocess.run(["git", "-C", path, "config", "gc.auto", "0"], check=True)
    assert land.quiet_maintenance(path) == ["gc.auto=0", "maintenance.auto=false"]


def test_a_directory_that_is_not_a_clone_is_refused(tmp_path, capsys):
    # Not a silent success: a config that could not be written is a repack that can still run.
    empty = tmp_path / "not-a-clone"
    empty.mkdir()
    assert land.quiet_maintenance(str(empty)) == []
    assert "REFUSED" in capsys.readouterr().err
