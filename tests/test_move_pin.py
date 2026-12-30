"""A pin move is a routine, and the routine refuses the one move that publishes a lie.

The rule: a pin is a pointer, the bundle hash is the evidence. Moving a console pin over
engine bytes that changed publishes the old engine's results beside a new commit, which is
what the pin exists to prevent - so the script refuses it and names the hash to drive against.
"""

import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SCRIPT = os.path.join(ROOT, "scripts", "move_pin.py")


def run(*args):
    return subprocess.run([sys.executable, SCRIPT] + list(args),
                          capture_output=True, text=True, cwd=ROOT)


def test_an_unknown_tool_is_named_not_guessed():
    result = run("nosuchtool", "abc1234")
    assert result.returncode != 0
    assert "no tool 'nosuchtool'" in result.stderr + result.stdout


def test_a_console_move_over_changed_bytes_is_refused():
    """The refusal is the point, so it is tested with the real repository state."""
    import json
    manifest = json.load(open(os.path.join(ROOT, "console", "engines", "manifest.json")))
    tool = "beaconhunter"
    entry = manifest[tool]
    repo = os.path.join(os.path.dirname(ROOT), tool)
    if not os.path.isdir(repo):
        import pytest
        pytest.skip("no clone of %s to compare against" % tool)
    head = subprocess.run(["git", "-C", repo, "rev-parse", "origin/main"],
                          capture_output=True, text=True).stdout.strip()
    if not head:
        import pytest
        pytest.skip("no origin/main in the %s clone" % tool)
    # A dry run: this test is about the decision. The real move runs four generators and a
    # check that clones sixteen repositories, which is minutes, not a unit test.
    result = run(tool, head, "--console", "--repos", os.path.dirname(ROOT), "--dry-run")
    source = entry["files"][0]["source"]
    blob = subprocess.run(["git", "-C", repo, "show", "%s:%s" % (head, source)],
                          capture_output=True)
    if blob.returncode != 0:
        import pytest
        pytest.skip("%s is not at %s" % (source, head))
    import hashlib
    if hashlib.sha256(blob.stdout).hexdigest() == entry["files"][0]["sha256"]:
        # The bundle has not moved since the drive, so the move is legitimate and there is
        # nothing to refuse; the assertion below would be about a different day's state.
        import pytest
        pytest.skip("the bundle has not moved since the drive, so nothing should be refused")
    assert result.returncode != 0
    assert "the engine bundle changed" in result.stderr + result.stdout
    assert "--sha" in result.stderr + result.stdout


def load_move_pin():
    import importlib.util
    spec = importlib.util.spec_from_file_location("move_pin_under_test", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_a_nul_blob_in_the_index_is_named(tmp_path):
    """The corruption this box produces: every byte NUL, right size, and staged.

    A staged file is not a checked file. git status shows the path staged, check_staged sees
    a blob different from HEAD and passes, and the commit carries NULs. Four files went in
    that way on 2026-12-30 and push.sh caught them, not the script that staged them.
    """
    repo = str(tmp_path / "repo")
    os.makedirs(repo)

    def git(*args):
        return subprocess.run(["git", "-C", repo] + list(args), capture_output=True, text=True)

    git("init", "-q")
    git("config", "user.email", "t@example.com")
    git("config", "user.name", "t")
    page = os.path.join(repo, "page.html")
    with open(page, "w", encoding="utf-8") as handle:
        handle.write("<p>first</p>\n")
    git("add", "page.html")
    git("commit", "-q", "-m", "one")
    with open(page, "w", encoding="utf-8") as handle:
        handle.write("<p>second, and longer than before</p>\n")
    git("add", "page.html")

    move_pin = load_move_pin()
    assert move_pin.index_problems(repo, ["page.html"]) == []

    size = os.path.getsize(page)
    nul = tmp_path / "nul.bin"
    nul.write_bytes(b"\x00" * size)
    blob = git("hash-object", "-w", str(nul)).stdout.strip()
    assert git("update-index", "--cacheinfo", "100644,%s,page.html" % blob).returncode == 0

    problems = move_pin.index_problems(repo, ["page.html"])
    assert len(problems) == 1
    assert "page.html" in problems[0]
    assert blob in problems[0]

    git("add", "page.html")
    assert move_pin.index_problems(repo, ["page.html"]) == []


def test_a_citation_moves_only_where_the_new_commit_still_states_the_value(tmp_path):
    """A pin move carries the citations with it, except a figure the new copy re-measured."""
    repo = str(tmp_path / "toolx")
    os.makedirs(repo)

    def git(*args):
        return subprocess.run(["git", "-C", repo] + list(args), capture_output=True, text=True)

    git("init", "-q")
    git("config", "user.email", "t@example.com")
    git("config", "user.name", "t")
    facts = os.path.join(repo, "docs")
    os.makedirs(facts)
    with open(os.path.join(facts, "facts.html"), "w", encoding="utf-8") as handle:
        handle.write("<p>precision 0.9, recall 0.8</p>\n")
    git("add", "-A")
    git("commit", "-qm", "first")
    first = git("rev-parse", "HEAD").stdout.strip()
    with open(os.path.join(facts, "facts.html"), "w", encoding="utf-8") as handle:
        handle.write("<p>precision 0.9, recall 0.7</p>\n")
    git("add", "-A")
    git("commit", "-qm", "second")
    second = git("rev-parse", "HEAD").stdout.strip()

    spec = {"jsonld": [
        {"name": "Precision", "value": "0.9",
         "sources": [{"repo": "x/toolx", "commit": first, "path": "docs/facts.html"}]},
        {"name": "Recall", "value": "0.8",
         "sources": [{"repo": "x/toolx", "commit": first, "path": "docs/facts.html"}]},
    ]}
    move_pin = load_move_pin()
    moved, left = move_pin.resource_figures(spec, second, str(tmp_path))
    assert moved == 1
    assert spec["jsonld"][0]["sources"][0]["commit"] == second
    assert spec["jsonld"][1]["sources"][0]["commit"] == first
    assert len(left) == 1 and "Recall" in left[0]
