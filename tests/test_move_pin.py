"""A pin move is a routine, and the routine refuses the one move that publishes a lie.

The rule: a pin is a pointer, the bundle hash is the evidence. Moving a console pin over
engine bytes that changed publishes the old engine's results beside a new commit, which is
what the pin exists to prevent - so the script refuses it and names the hash to drive against.
"""

import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SCRIPT = os.path.join(ROOT, "scripts", "move_pin.py")


def run(*args, env=None):
    environment = dict(os.environ)
    environment.update(env or {})
    return subprocess.run([sys.executable, SCRIPT] + list(args),
                          capture_output=True, text=True, cwd=ROOT, env=environment)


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


def test_a_dry_run_writes_nothing_at_all(tmp_path):
    """A dry run that writes three records and skips the fourth is how a half-move happens.

    Driven against loghawk at a commit whose bundle is already recorded, because a dry run
    that stops earlier at "the engine bundle changed" never reaches a write and would pass
    this test without testing anything.
    """
    import json
    from pathlib import Path as _Path
    sha = "fd6624e420f93562e86dfeffc28f034648930d50fae58529de3950e28ae36645"
    # loghawk has two commits at this bundle, so whichever one is pinned today, the other is a
    # move that passes the bundle check and reaches the writes this test is about.
    pinned = re.search(r'"loghawk": \("loghawk", "([0-9a-f]+)"',
                       (_Path(ROOT) / "scripts" / "build_console.py").read_text(encoding="utf-8")).group(1)
    # Two commits that share the current bundle and the current docs/SCALE.md, so the move passes
    # the bundle check and the README row pre-flight and reaches the writes this test is about.
    # The older pair (071a8c2 / 4d2ce74f) is now refused by the row pre-flight, correctly: those
    # commits state the previous throughput, so a move to them would strand the row.
    target = "afdcf2c" if pinned.startswith("56353e3") else "56353e3"
    watched = [_Path(ROOT) / name for name in ("figures.json", "console/PROVEN.json",
                                               "console/engines/manifest.json",
                                               "scripts/build_console.py")]
    import pytest
    if not os.path.isdir(os.path.join(os.path.dirname(ROOT), "loghawk")):
        pytest.skip("no loghawk clone to drive a move against")
    before = {path: path.read_bytes() for path in watched}
    try:
        # Its own journal path: the real one belongs to whichever move is running this suite.
        journal = _Path(ROOT) / "console" / ".pin-move-in-progress.json"
        mine = _Path(tmp_path) / "dry-run-journal.json"
        result = run("loghawk", target, "--console", "--sha", sha,
                     "--repos", os.path.dirname(ROOT), "--dry-run",
                     env={"MOVE_PIN_JOURNAL": str(mine)})
        assert not journal.exists() or journal.read_text(encoding="utf-8").strip(), "empty journal"
        text = result.stderr + result.stdout
        assert "engine bundle changed" not in text, text
        assert result.returncode == 0, text
        changed = [str(path) for path, old in before.items() if path.read_bytes() != old]
        assert not changed, "a dry run wrote %s" % (changed,)
        assert not mine.exists(), "a dry run left a journal behind"
    finally:
        for path, old in before.items():
            if path.read_bytes() != old:
                path.write_bytes(old)


def test_an_unfinished_move_is_named_and_refused(tmp_path):
    """Three half-moves in one morning: the journal is what makes the fourth name itself.

    The journal path is overridden, because a test that wrote or deleted the real one wiped a
    live move's journal once and left the move looking finished.
    """
    journal = tmp_path / "pin-move-in-progress.json"
    journal.write_text('{"tool": "loghawk", "commit": "4d2ce74f", "console": true, '
                       '"sha": "90c12b9f", "pid": 1, "started": "2026-12-30T09:00:00"}\n',
                       encoding="utf-8")
    result = run("loghawk", "4d2ce74f", "--console", "--repos", os.path.dirname(ROOT),
                 env={"MOVE_PIN_JOURNAL": str(journal)})
    assert result.returncode != 0
    text = result.stderr + result.stdout
    assert "an earlier move did not finish" in text
    assert "scripts/move_pin.py loghawk 4d2ce74f --console --sha 90c12b9f" in text
    assert journal.exists(), "a refused run must not consume the journal it refused over"


def test_a_move_is_not_refused_by_its_own_journal(tmp_path):
    """The move's own children run while its journal exists; they are not a second move."""
    journal = tmp_path / "pin-move-in-progress.json"
    journal.write_text('{"tool": "loghawk", "commit": "4d2ce74f", "console": true, '
                       '"sha": "90c12b9f", "pid": %d, "started": "2026-12-30T09:00:00"}\n'
                       % os.getpid(), encoding="utf-8")
    result = run("loghawk", "4d2ce74f", "--console", "--repos", os.path.dirname(ROOT),
                 "--dry-run", env={"MOVE_PIN_JOURNAL": str(journal),
                                   "MOVE_PIN_JOURNAL_PID": str(os.getpid())})
    assert "an earlier move did not finish" not in (result.stderr + result.stdout)
