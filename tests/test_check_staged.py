"""A commit that silently drops an edit is the failure this check exists to name.

Git skips a restored file whose mtime is older than its stat cache entry: `git add` does
nothing and `git status` reports a clean tree while the working tree holds the edit. The check
compares the working tree's blob hash to HEAD's, so the skip cannot hide.
"""

import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SCRIPT = os.path.join(ROOT, "scripts", "check_staged.py")


def git(repo, *args):
    return subprocess.run(["git", "-C", repo] + list(args), capture_output=True, text=True)


def make_repo(tmp_path):
    repo = str(tmp_path / "repo")
    os.makedirs(repo)
    git(repo, "init", "-q")
    git(repo, "config", "user.email", "t@example.com")
    git(repo, "config", "user.name", "t")
    with open(os.path.join(repo, "a.txt"), "w", encoding="utf-8") as handle:
        handle.write("one\n")
    git(repo, "add", "a.txt")
    git(repo, "commit", "-q", "-m", "one")
    return repo


def check(repo, *args):
    return subprocess.run([sys.executable, SCRIPT, "--root", repo] + list(args),
                          capture_output=True, text=True)


def test_an_unstaged_edit_is_named(tmp_path):
    repo = make_repo(tmp_path)
    with open(os.path.join(repo, "a.txt"), "w", encoding="utf-8") as handle:
        handle.write("two\n")
    result = check(repo, "--intends", "a.txt")
    assert result.returncode != 0
    assert "not staged" in result.stderr


def test_a_restored_file_git_will_skip_is_named(tmp_path):
    """The trap itself: same bytes as HEAD, so the commit cannot carry the change."""
    repo = make_repo(tmp_path)
    result = check(repo, "--intends", "a.txt")
    assert result.returncode != 0
    assert "byte-identical to HEAD" in result.stderr
    assert "touch" in result.stderr


def test_a_staged_change_passes(tmp_path):
    repo = make_repo(tmp_path)
    with open(os.path.join(repo, "a.txt"), "w", encoding="utf-8") as handle:
        handle.write("two\n")
    git(repo, "add", "a.txt")
    result = check(repo, "--intends", "a.txt")
    assert result.returncode == 0, result.stderr
    assert "each staged with a different blob" in result.stdout

def test_a_repository_with_no_commits_yet_is_not_a_finding(tmp_path):
    """The first commit in a new repository has no HEAD to diff against.

    `git diff HEAD` fails there, and the guard used to die on it: a correct state
    reported as a failure, which is the one thing a guard must never do.
    """
    repo = str(tmp_path / "fresh")
    os.makedirs(repo)
    git(repo, "init", "-q")
    with open(os.path.join(repo, "a.txt"), "w", encoding="utf-8") as handle:
        handle.write("one\n")
    git(repo, "add", "a.txt")
    result = check(repo, "--intends-all")
    assert result.returncode == 0, result.stderr
    assert "1 file(s) intended" in result.stdout
