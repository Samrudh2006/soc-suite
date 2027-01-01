"""The served record describes the bytes a reader receives, and its commit is provenance.

A file cannot contain the commit that contains it, so a record names the commit before its deploy.
"The diff to the head is the record alone" holds for exactly one commit and breaks on the next
unrelated landing, so the checkable form is scoped to served files: every listed path hashes to its
recorded sha256 in the served bytes, the named commit is an ancestor of the head, and no listed
file changed in between. These cases plant each fault separately, including the one the old form
got wrong - an unrelated commit after the record, which must pass.
"""
import datetime
import hashlib
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "scripts"))

import check_served_records as guard  # noqa: E402


def git(repo, *args):
    return subprocess.run(["git", "-C", repo] + list(args), capture_output=True, text=True).stdout.strip()


def commit(repo, files, message):
    for path, text in files.items():
        full = os.path.join(repo, path)
        os.makedirs(os.path.dirname(full), exist_ok=True) if os.path.dirname(full) else None
        with open(full, "w", encoding="utf-8") as handle:
            handle.write(text)
    git(repo, "add", "-A")
    env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.com",
               GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.com")
    subprocess.run(["git", "-C", repo, "commit", "-q", "-m", message], env=env, check=True)
    return git(repo, "rev-parse", "HEAD")


def sha(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def repo(tmp_path, page="page one\n"):
    path = tmp_path / "tool"
    path.mkdir()
    subprocess.run(["git", "-C", str(path), "init", "-q", "-b", "main"], check=True)
    commit(str(path), {"index.html": page}, "the page")
    return str(path)


def record_for(named, page="page one\n", extra=None):
    files = {"index.html": sha(page)}
    files.update(extra or {})
    return {"commit": named, "files": files}


def served(pages):
    """A getter that answers the site's paths, so the check reads bytes the way it does live."""
    def get(path):
        return pages.get(path, None)
    return get


def test_a_record_whose_served_bytes_match_passes(tmp_path):
    path = repo(tmp_path)
    named = git(path, "rev-parse", "HEAD")
    commit(path, {"build.json": "{}\n"}, "the record")
    git(path, "update-ref", "refs/remotes/origin/main", git(path, "rev-parse", "HEAD"))
    problem, note = guard.verdict(record_for(named), path, "tool", fetch_first=False,
                                  getter=served({"tool/index.html": b"page one\n"}))
    assert problem == "", (problem, note)


def test_an_unrelated_commit_after_the_record_still_passes(tmp_path):
    # The old form failed this: the diff carried tests/ and the record was called stale. Nothing a
    # reader receives changed, so the record is still true.
    path = repo(tmp_path)
    named = git(path, "rev-parse", "HEAD")
    commit(path, {"build.json": "{}\n"}, "the record")
    commit(path, {"tests/test_x.py": "def test(): pass\n"}, "a later test")
    git(path, "update-ref", "refs/remotes/origin/main", git(path, "rev-parse", "HEAD"))
    problem, note = guard.verdict(record_for(named), path, "tool", fetch_first=False,
                                  getter=served({"tool/index.html": b"page one\n"}))
    assert problem == "", (problem, note)


def test_a_served_file_changed_after_the_record_fails(tmp_path):
    path = repo(tmp_path)
    named = git(path, "rev-parse", "HEAD")
    commit(path, {"build.json": "{}\n"}, "the record")
    commit(path, {"index.html": "page two\n"}, "a later page change")
    git(path, "update-ref", "refs/remotes/origin/main", git(path, "rev-parse", "HEAD"))
    problem, _ = guard.verdict(record_for(named), path, "tool", fetch_first=False,
                               getter=served({"tool/index.html": b"page two\n"}))
    assert "changed after it" in problem and "index.html" in problem, problem


def test_served_bytes_that_do_not_hash_to_the_record_fail(tmp_path):
    path = repo(tmp_path)
    named = git(path, "rev-parse", "HEAD")
    commit(path, {"build.json": "{}\n"}, "the record")
    git(path, "update-ref", "refs/remotes/origin/main", git(path, "rev-parse", "HEAD"))
    problem, _ = guard.verdict(record_for(named), path, "tool", fetch_first=False,
                               getter=served({"tool/index.html": b"a different page\n"}))
    assert "does not describe what is served" in problem, problem


def test_a_listed_path_the_site_does_not_serve_fails(tmp_path):
    path = repo(tmp_path)
    named = git(path, "rev-parse", "HEAD")
    commit(path, {"build.json": "{}\n"}, "the record")
    git(path, "update-ref", "refs/remotes/origin/main", git(path, "rev-parse", "HEAD"))
    problem, _ = guard.verdict(record_for(named, extra={"docs/gone.html": "0" * 64}), path, "tool",
                               fetch_first=False, getter=served({"tool/index.html": b"page one\n"}))
    assert "does not serve" in problem, problem


def test_a_docs_prefix_is_served_at_the_site_root(tmp_path):
    path = repo(tmp_path)
    commit(path, {"docs/index.html": "docs page\n"}, "the docs page")
    named = git(path, "rev-parse", "HEAD")
    commit(path, {"build.json": "{}\n"}, "the record")
    git(path, "update-ref", "refs/remotes/origin/main", git(path, "rev-parse", "HEAD"))
    problem, note = guard.verdict({"commit": named, "files": {"docs/index.html": sha("docs page\n")}},
                                  path, "tool", fetch_first=False,
                                  getter=served({"tool/index.html": b"docs page\n"}))
    assert problem == "", (problem, note)


def test_a_single_page_record_is_read_as_one_listed_file(tmp_path):
    path = repo(tmp_path)
    named = git(path, "rev-parse", "HEAD")
    commit(path, {"build.json": "{}\n"}, "the record")
    git(path, "update-ref", "refs/remotes/origin/main", git(path, "rev-parse", "HEAD"))
    problem, note = guard.verdict({"commit": named, "html_sha256": sha("page one\n")}, path, "tool",
                                  fetch_first=False, getter=served({"tool/index.html": b"page one\n"}))
    assert problem == "", (problem, note)


def test_a_record_from_another_history_fails(tmp_path):
    path = repo(tmp_path)
    commit(path, {"build.json": "{}\n"}, "the record")
    git(path, "update-ref", "refs/remotes/origin/main", git(path, "rev-parse", "HEAD"))
    problem, _ = guard.verdict({"commit": "0" * 40, "files": {"index.html": sha("page one\n")}}, path,
                               "tool", fetch_first=False, getter=served({"tool/index.html": b"page one\n"}))
    assert "not an ancestor" in problem, problem


def test_a_record_naming_no_commit_fails(tmp_path):
    path = repo(tmp_path)
    problem, _ = guard.verdict({"files": {"index.html": sha("page one\n")}}, path, "tool",
                               fetch_first=False, getter=served({"tool/index.html": b"page one\n"}))
    assert "names no commit" in problem, problem


def test_a_record_listing_no_hash_fails(tmp_path):
    path = repo(tmp_path)
    named = git(path, "rev-parse", "HEAD")
    problem, _ = guard.verdict({"commit": named}, path, "tool", fetch_first=False,
                               getter=served({"tool/index.html": b"page one\n"}))
    assert "no served file with a sha256" in problem, problem


def test_an_exception_needs_a_reason_an_owner_and_a_review_date(tmp_path, monkeypatch):
    table = tmp_path / "exceptions.json"
    table.write_text(json.dumps({"kapala": {"reason": "x", "owner_agent": "", "review_by": "2027-01-15"}}))
    monkeypatch.setattr(guard, "EXCEPTIONS", str(table))
    entries, problems = guard.exceptions()
    assert any("no owner_agent" in p for p in problems), problems
    assert "kapala" in entries


def test_an_owner_that_is_not_an_agent_id_is_a_failure(tmp_path, monkeypatch):
    table = tmp_path / "exceptions.json"
    table.write_text(json.dumps({"kapala": {"reason": "x", "owner_agent": "main", "review_by": "2027-01-15"}}))
    monkeypatch.setattr(guard, "EXCEPTIONS", str(table))
    _, problems = guard.exceptions()
    assert any("not an agent id" in p for p in problems), problems


def test_an_expired_review_date_is_a_failure(tmp_path, monkeypatch):
    table = tmp_path / "exceptions.json"
    table.write_text(json.dumps({"kapala": {"reason": "x", "owner_agent": "agent-" + "A" * 22,
                                            "review_by": "2020-01-01"}}))
    monkeypatch.setattr(guard, "EXCEPTIONS", str(table))
    entries, problems = guard.exceptions()
    assert not problems, problems
    assert guard.expired(entries["kapala"], datetime.date(2027, 1, 1))


def test_an_exception_for_a_tool_that_now_passes_is_stale():
    assert guard.stale({"kapala"}, {"kapala": {}, "vajra": {}}) == ["vajra"]


def test_a_digest_that_resolves_at_the_stamp_commit_passes(tmp_path):
    # A page that bakes its own label cannot contain the label of the commit that contains it, so
    # the stamped blob is the stamp commit's. The digest resolves there and the pass line names it.
    path = repo(tmp_path, page="page one\nbuild 1111111\n")
    named = git(path, "rev-parse", "HEAD")
    commit(path, {"index.html": "page one\nbuild 2222222\n"}, "the stamp writes the label")
    stamp = git(path, "rev-parse", "HEAD")
    commit(path, {"build.json": "{}\n"}, "the record")
    git(path, "update-ref", "refs/remotes/origin/main", git(path, "rev-parse", "HEAD"))
    stamped = "page one\nbuild 2222222\n"
    problem, note = guard.verdict({"commit": named, "files": {"index.html": sha(stamped)}}, path,
                                  "tool", fetch_first=False,
                                  getter=served({"tool/index.html": stamped.encode()}))
    assert problem == "", problem
    assert stamp[:7] in note, note


def test_a_page_changed_after_the_named_commit_beyond_the_stamp_fails(tmp_path):
    path = repo(tmp_path)
    named = git(path, "rev-parse", "HEAD")
    commit(path, {"index.html": "page two, and a new paragraph\n"}, "a content edit, not a stamp")
    commit(path, {"build.json": "{}\n"}, "the record")
    git(path, "update-ref", "refs/remotes/origin/main", git(path, "rev-parse", "HEAD"))
    problem, _ = guard.verdict({"commit": named, "files": {"index.html": sha("page two, and a new paragraph\n")}},
                               path, "tool", fetch_first=False,
                               getter=served({"tool/index.html": b"page two, and a new paragraph\n"}))
    assert "not the stamp" in problem and "index.html" in problem, problem


def test_a_digest_that_is_in_no_commit_fails(tmp_path):
    # The stamp ran over an uncommitted edit: every working-tree comparison agrees and the record
    # describes bytes that exist nowhere in this history.
    path = repo(tmp_path)
    named = git(path, "rev-parse", "HEAD")
    commit(path, {"build.json": "{}\n"}, "the record")
    git(path, "update-ref", "refs/remotes/origin/main", git(path, "rev-parse", "HEAD"))
    problem, _ = guard.verdict({"commit": named, "files": {"index.html": sha("bytes in no commit\n")}},
                               path, "tool", fetch_first=False,
                               getter=served({"tool/index.html": b"bytes in no commit\n"}))
    assert "in no commit" in problem, problem


def test_a_generated_file_with_no_blob_in_history_passes(tmp_path):
    # build.js is written by the deploy and committed nowhere, so it has no blob to be truthful
    # about; its bytes are still checked against what the site serves. dangle serves one.
    path = repo(tmp_path)
    named = git(path, "rev-parse", "HEAD")
    commit(path, {"build.json": "{}\n"}, "the record")
    git(path, "update-ref", "refs/remotes/origin/main", git(path, "rev-parse", "HEAD"))
    problem, note = guard.verdict({"commit": named,
                                   "files": {"index.html": sha("page one\n"),
                                             "build.js": sha("generated at deploy\n")}},
                                  path, "tool", fetch_first=False,
                                  getter=served({"tool/index.html": b"page one\n",
                                                 "tool/build.js": b"generated at deploy\n"}))
    assert problem == "", (problem, note)


def test_an_undecided_tool_is_not_a_tool_that_passes():
    # A tool whose clone is missing has not been measured, so its waiver is not stale - the stale
    # test is about a fault that is gone, and "we could not look" is not that.
    deferred = {"dangle": {"reason": "x", "owner_agent": "agent-" + "A" * 22, "review_by": "2027-01-15"}}
    owing = set()
    unknown = {"dangle"}
    assert guard.stale(owing | unknown, deferred) == []
