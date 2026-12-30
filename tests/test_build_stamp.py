"""A manifest is held to the served bytes, and a manifest that can prove nothing says so.

The fault being caught is netram's: an identity file answered from an edge cache, or a stale
copy in the repository, so the one line that reports the build reports the previous one. Both
look fine to a reader, so the check compares the manifest's own hash for a page against the
page the site actually serves.
"""

import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import check_build_stamp as cbs  # noqa: E402

BODY = b"<html>current deploy</html>"
GOOD = hashlib.sha256(BODY).hexdigest()


def fake(body=BODY, status=200):
    def get(url):
        return status, body
    return get


def test_a_manifest_that_agrees_with_the_served_page_is_clean():
    manifest = {"files": {"index.html": GOOD[:16]}}
    assert cbs.problems_for("site", manifest, fake()) == []


def test_a_manifest_from_another_deploy_is_stale():
    manifest = {"files": {"index.html": "0" * 16}}
    problems = cbs.problems_for("site", manifest, fake())
    assert [kind for kind, _ in problems] == ["stale"]
    assert "another deploy" in problems[0][1]


def test_a_manifest_naming_only_source_files_is_a_note_not_a_failure():
    manifest = {"files": {"src/app.py": GOOD[:16]}}
    problems = cbs.problems_for("site", manifest, fake())
    assert [kind for kind, _ in problems] == ["note"]


def test_a_commit_only_manifest_is_unverified_rather_than_passed():
    problems = cbs.problems_for("site", {"commit": "27515d4"}, fake())
    assert [kind for kind, _ in problems] == ["note"]
    assert "unverified" in problems[0][1]


def test_a_site_with_no_build_json_is_not_a_failure():
    import urllib.error

    def missing(url):
        raise urllib.error.HTTPError(url, 404, "not found", {}, None)

    assert cbs.problems_for("site", {"files": {}}, missing) == [
        ("note", "site: build.json names no file and no commit")]
