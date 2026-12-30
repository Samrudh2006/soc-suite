"""Where a guard finds a sibling clone.

Both guards that read another repository found it at os.path.dirname(ROOT)/<name>,
with the name taken from the row's own text and SOCSUITE_REPOS ignored. That passed
where the clones sat next to soc-suite and failed in the build, where they are under
$RUNNER_TEMP/repos - and on 2026-12-30 it passed on a developer's machine only because
a stale lowercase clone of PhishScope was there too.
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import repo_paths  # noqa: E402


def test_socsuite_repos_wins_over_the_parent_directory(tmp_path, monkeypatch):
    (tmp_path / "loghawk").mkdir()
    monkeypatch.setenv("SOCSUITE_REPOS", str(tmp_path))
    assert repo_paths.sibling("loghawk") == str(tmp_path / "loghawk")


def test_the_name_matches_regardless_of_case(tmp_path, monkeypatch):
    (tmp_path / "PhishScope").mkdir()
    monkeypatch.setenv("SOCSUITE_REPOS", str(tmp_path))
    assert repo_paths.sibling("phishscope") == str(tmp_path / "PhishScope")
    assert repo_paths.sibling("PhishScope") == str(tmp_path / "PhishScope")


def test_a_repository_that_is_not_there_is_none(tmp_path, monkeypatch):
    monkeypatch.setenv("SOCSUITE_REPOS", str(tmp_path))
    assert repo_paths.sibling("nonesuch") is None
    assert repo_paths.sibling("") is None
