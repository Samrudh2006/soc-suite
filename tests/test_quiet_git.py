"""The quiet-git override reaches the commands nobody remembered.

A landing that passes `-c gc.auto=0` to the three commands it was thinking about has switched
auto-gc off for three commands; git starts a detached repack from any command that touches the
object store, and the next read catches the pack mid-write. These cases pin the property that
matters: a child process inherits the override, so the command that was not thought about gets it
too, and a clone with no config of its own still answers 0.
"""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "scripts"))

import quiet_git  # noqa: E402


def test_the_environment_carries_both_overrides():
    env = quiet_git.env()
    values = {env["GIT_CONFIG_KEY_%d" % i]: env["GIT_CONFIG_VALUE_%d" % i]
              for i in range(int(env["GIT_CONFIG_COUNT"]))}
    assert values["gc.auto"] == "0"
    assert values["maintenance.auto"] == "false"


def test_an_existing_count_is_appended_to_not_replaced(monkeypatch):
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "core.hooksPath")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", "/dev/null")
    env = quiet_git.env()
    assert env["GIT_CONFIG_KEY_0"] == "core.hooksPath"
    assert int(env["GIT_CONFIG_COUNT"]) == 3
    assert env["GIT_CONFIG_KEY_2"] == "maintenance.auto"


def test_a_child_git_in_a_clone_with_no_config_answers_zero(tmp_path):
    repo = tmp_path / "clone"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init", "-q", "-b", "main"], check=True)
    # No config written in the clone, and the override stripped from this process's own
    # environment, so the answer can only come from the environment the helper builds. Without the
    # strip the case passes or fails on whatever the caller inherited - it failed inside the land
    # gate, which hands the suite the overrides, and that is a test measuring its parent.
    clean = {k: v for k, v in os.environ.items() if not k.startswith("GIT_CONFIG_")}
    plain = subprocess.run(["git", "-C", str(repo), "config", "--get", "gc.auto"],
                           capture_output=True, text=True, env=clean)
    assert plain.returncode != 0 and not plain.stdout.strip()
    quiet = subprocess.run(["git", "-C", str(repo), "config", "--get", "gc.auto"],
                           capture_output=True, text=True, env=quiet_git.env())
    assert quiet.stdout.strip() == "0", quiet
