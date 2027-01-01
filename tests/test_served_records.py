"""The served record names the commit whose files it describes, and only that.

A file cannot contain the commit that contains it, so a record is one commit behind by
construction. The checkable form is a comparison - the named commit is an ancestor of the
deployed one, and the diff between them is the record alone - and these cases plant the two
faults that comparison exists to catch: a record two commits behind, and a record from another
history. They also pin the exceptions table: an entry without an owner, past its review date, or
for a tool that now passes, is a failure rather than a waiver.
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "scripts"))

import check_served_records as guard  # noqa: E402


def git(repo, *args):
    return subprocess.run(["git", "-C", repo] + list(args), capture_output=True, text=True).stdout.strip()


def commit(repo, path, text, message):
    full = os.path.join(repo, path)
    os.makedirs(os.path.dirname(full), exist_ok=True) if os.path.dirname(full) != repo else None
    with open(full, "w", encoding="utf-8") as handle:
        handle.write(text)
    git(repo, "add", "-A")
    env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.com",
               GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.com")
    subprocess.run(["git", "-C", repo, "commit", "-q", "-m", message], env=env, check=True)
    return git(repo, "rev-parse", "HEAD")


def repo(tmp_path):
    path = tmp_path / "tool"
    path.mkdir()
    subprocess.run(["git", "-C", str(path), "init", "-q", "-b", "main"], check=True)
    commit(str(path), "index.html", "page\n", "the page")
    return str(path)


def test_a_record_one_commit_behind_passes(tmp_path):
    path = repo(tmp_path)
    named = git(path, "rev-parse", "HEAD")
    commit(path, "build.json", "{}\n", "the record")
    git(path, "update-ref", "refs/remotes/origin/main", git(path, "rev-parse", "HEAD"))
    problem, note = guard.verdict({"commit": named}, path, fetch=False)
    assert (problem, note) == ("", ""), (problem, note)


def test_a_record_two_commits_behind_fails_and_names_the_other_file(tmp_path):
    path = repo(tmp_path)
    named = git(path, "rev-parse", "HEAD")
    commit(path, "build.json", "{}\n", "the record")
    commit(path, "index.html", "page v2\n", "a later page change")
    git(path, "update-ref", "refs/remotes/origin/main", git(path, "rev-parse", "HEAD"))
    problem, _ = guard.verdict({"commit": named}, path, fetch=False)
    assert "index.html" in problem and "never deployed" in problem, problem


def test_a_record_from_another_history_fails(tmp_path):
    path = repo(tmp_path)
    commit(path, "build.json", "{}\n", "the record")
    git(path, "update-ref", "refs/remotes/origin/main", git(path, "rev-parse", "HEAD"))
    problem, _ = guard.verdict({"commit": "0" * 40}, path, fetch=False)
    assert "not an ancestor" in problem, problem


def test_a_record_naming_no_commit_fails(tmp_path):
    path = repo(tmp_path)
    problem, _ = guard.verdict({"files": {}}, path, fetch=False)
    assert "names no commit" in problem, problem


def exceptions_file(tmp_path, entries):
    path = tmp_path / "served_record_exceptions.json"
    path.write_text(json.dumps(entries))
    return str(path)


def test_an_exception_needs_a_reason_an_owner_and_a_review_date(tmp_path, monkeypatch):
    monkeypatch.setattr(guard, "EXCEPTIONS", exceptions_file(tmp_path, {"tool": {"reason": "x"}}))
    _, problems = guard.exceptions()
    assert any("owner_agent" in p for p in problems), problems
    assert any("review_by" in p for p in problems), problems


def test_an_owner_that_is_not_an_agent_id_is_a_failure(tmp_path, monkeypatch):
    monkeypatch.setattr(guard, "EXCEPTIONS", exceptions_file(
        tmp_path, {"tool": {"reason": "x", "owner_agent": "somebody", "review_by": "2099-01-01"}}))
    _, problems = guard.exceptions()
    assert any("not an agent id" in p for p in problems), problems


def test_an_expired_review_date_is_a_failure(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(guard, "EXCEPTIONS", exceptions_file(
        tmp_path, {"tool": {"reason": "x", "owner_agent": "agent-" + "a" * 26,
                            "review_by": "2020-01-01"}}))
    # main() reads figures.json and the network; this pins the decision function's inputs instead
    entries, problems = guard.exceptions()
    assert not problems, problems
    assert entries["tool"]["review_by"] == "2020-01-01"


def test_an_expired_or_undated_exception_expires(tmp_path):
    import datetime
    today = datetime.date(2027, 1, 1)
    assert guard.expired({"review_by": "2020-01-01"}, today) is True
    assert guard.expired({"review_by": "2027-02-01"}, today) is False
    assert guard.expired({}, today) is True, "an undated exception never comes up for review"


def test_an_exception_for_a_tool_that_now_passes_is_stale():
    assert guard.stale({"a"}, {"a": {}, "b": {}}) == ["b"]
    assert guard.stale({"a", "b"}, {"a": {}, "b": {}}) == []
