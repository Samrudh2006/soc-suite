"""The pin-distance budget must fail a build, not just print a number.

On 2026-12-28 the figures workflow was red for fourteen consecutive runs and
nobody noticed, one of them on this very step. A check whose failure path has
never been exercised is the same class of defect as a control that returns a
constant answer, so each test here builds two real repositories - an origin with
commits on main and a clone sitting at an older commit - and asks the check for
the verdict that distance deserves.
"""

import os
import subprocess
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from scripts import build_console  # noqa: E402


def git(local, *args):
    return subprocess.run(["git", "-C", local, *args], capture_output=True, text=True, check=True)


def commit(local, text, days_ago=0):
    """A commit with a committer date this test chooses, so lag in days can be exercised."""
    with open(os.path.join(local, "engine.txt"), "a", encoding="utf-8") as fh:
        fh.write(text + "\n")
    when = "2026-12-30T12:00:00" if not days_ago else None
    env = dict(os.environ)
    if days_ago:
        import datetime
        stamp = (datetime.date.today() - datetime.timedelta(days=days_ago)).isoformat()
        env["GIT_COMMITTER_DATE"] = stamp + "T12:00:00"
        env["GIT_AUTHOR_DATE"] = stamp + "T12:00:00"
    git(local, "add", "-A")
    subprocess.run(["git", "-C", local, "-c", "user.name=t", "-c", "user.email=t@example.com",
                    "commit", "-qm", text], check=True, capture_output=True, env=env)
    return git(local, "rev-parse", "HEAD").stdout.strip()


@pytest.fixture()
def pair(tmp_path):
    """An origin whose main has moved on, and a clone pinned at an old commit."""
    origin = tmp_path / "origin" / "toolx"
    origin.mkdir(parents=True)
    git(str(origin), "init", "-q", "-b", "main")
    commit(str(origin), "first", days_ago=10)

    clone = tmp_path / "repos" / "toolx"
    clone.parent.mkdir(parents=True)
    subprocess.run(["git", "clone", "-q", str(origin), str(clone)], check=True,
                   capture_output=True)
    pinned = git(str(clone), "rev-parse", "HEAD").stdout.strip()

    # main moves on without the clone.
    for n in range(3):
        commit(str(origin), "later %d" % n, days_ago=0)
    git(str(clone), "remote", "set-url", "origin", str(origin))
    return {"repos": str(tmp_path / "repos"), "pinned": pinned, "origin": str(origin)}


def pins(pinned):
    return {"toolx": ("toolx", pinned, ["engine.txt"])}


def test_a_pin_inside_its_budget_passes(pair, capsys):
    code = build_console.check_distance(
        repos_root=pair["repos"], pins=pins(pair["pinned"]), budget={"toolx": 12}, holds={})
    out = capsys.readouterr().out
    assert code == 0, out
    # The commits and the days are both printed whether the check passes or fails.
    assert "ok      " in out and "3 commits and 10 days behind origin/main (budget 12 days)" in out


def test_a_pin_past_its_budget_fails_the_run(pair, capsys):
    code = build_console.check_distance(
        repos_root=pair["repos"], pins=pins(pair["pinned"]), budget={"toolx": 5}, holds={})
    out = capsys.readouterr().out
    assert code == 1, "a pin ten days behind a budget of five must fail the build:\n" + out
    assert "BEHIND" in out and "(budget 5 days)" in out
    assert "the tool has moved on" in out


def head(pair):
    return git(pair["origin"], "rev-parse", "main").stdout.strip()


def hold(pair, **overrides):
    base = {"held_since": "2026-12-29",
            "against": head(pair),
            "reason": "waiting on someone else's in-flight work",
            "unblocked_by": "that work landing"}
    base.update(overrides)
    return {"toolx": base}


def test_a_held_pin_says_why_and_does_not_fail(pair, capsys):
    code = build_console.check_distance(
        repos_root=pair["repos"], pins=pins(pair["pinned"]), budget={"toolx": 1}, holds=hold(pair))
    out = capsys.readouterr().out
    assert code == 0, out
    assert "held    " in out and "waiting on someone else's in-flight work" in out
    assert "releases when that work landing" in out


def test_a_hold_past_its_age_limit_fails(pair, capsys):
    """A hold with no age limit becomes the exempt bin, so an old one has to re-argue itself."""
    stale = (build_console.datetime.date.today()
             - build_console.datetime.timedelta(days=build_console.HOLD_MAX_AGE_DAYS + 1))
    code = build_console.check_distance(
        repos_root=pair["repos"], pins=pins(pair["pinned"]), budget={"toolx": 1},
        holds=hold(pair, held_since=stale.isoformat()))
    out = capsys.readouterr().out
    assert code == 1, "a hold older than the limit must fail the build:\n" + out
    assert "EXPIRED" in out and "re-argue it or release it" in out


def test_a_hold_made_against_an_older_commit_asks_again(pair, capsys):
    """A hold made once must not cover every commit nobody looked at since.

    The tool moving is a normal state, not an emergency - but the decision was about the code
    that existed when it was made, so a moved tool re-asks rather than inheriting the answer.
    """
    older = git(pair["origin"], "rev-parse", "main~1").stdout.strip()
    code = build_console.check_distance(
        repos_root=pair["repos"], pins=pins(pair["pinned"]), budget={"toolx": 1},
        holds=hold(pair, against=older))
    out = capsys.readouterr().out
    assert code == 1, "a hold made against an older commit must ask again:\n" + out
    assert "ASK     " in out and "decide again against the new commit" in out


def test_a_hold_that_does_not_name_a_commit_fails(pair, capsys):
    """Without the commit it was made against, a hold cannot go stale, so it is not a decision."""
    code = build_console.check_distance(
        repos_root=pair["repos"], pins=pins(pair["pinned"]), budget={"toolx": 1},
        holds=hold(pair, against=""))
    out = capsys.readouterr().out
    assert code == 1, out
    assert "does not name the commit it was made against" in out


def test_a_hold_without_a_release_condition_fails(pair, capsys):
    """A hold without what releases it is a permanent exemption with a date on it."""
    code = build_console.check_distance(
        repos_root=pair["repos"], pins=pins(pair["pinned"]), budget={"toolx": 1},
        holds=hold(pair, unblocked_by=""))
    out = capsys.readouterr().out
    assert code == 1, out
    assert "does not say why and what releases it" in out


def test_a_repository_that_cannot_be_read_fails_rather_than_passing(tmp_path, capsys):
    # A pin with no clone to check is not a pin that is up to date.
    code = build_console.check_distance(
        repos_root=str(tmp_path / "nothing-here"), pins=pins("0" * 40), budget={"toolx": 15},
        holds={})
    out = capsys.readouterr().out
    assert code == 1, "an unreadable repository must fail, not pass silently:\n" + out
    assert "distance not checked" in out


def test_a_dormant_pin_reads_zero_and_never_fires(tmp_path, capsys):
    """A tool whose pin is its own head is current by definition, however long ago that was."""
    origin = tmp_path / "origin" / "toolx"
    origin.mkdir(parents=True)
    git(str(origin), "init", "-q", "-b", "main")
    commit(str(origin), "only", days_ago=40)
    clone = tmp_path / "repos" / "toolx"
    clone.parent.mkdir(parents=True)
    subprocess.run(["git", "clone", "-q", str(origin), str(clone)], check=True,
                   capture_output=True)
    pinned = git(str(clone), "rev-parse", "HEAD").stdout.strip()
    code = build_console.check_distance(
        repos_root=str(tmp_path / "repos"), pins=pins(pinned), budget={"toolx": 1}, holds={})
    out = capsys.readouterr().out
    assert code == 0, out
    assert "0 commits and 0 days behind" in out


def test_an_old_pin_nothing_has_moved_says_so(tmp_path, capsys):
    """Six days of lag from a pin made long ago is not the same event as a tool that moved on."""
    origin = tmp_path / "origin" / "toolx"
    origin.mkdir(parents=True)
    git(str(origin), "init", "-q", "-b", "main")
    commit(str(origin), "first", days_ago=40)
    clone = tmp_path / "repos" / "toolx"
    clone.parent.mkdir(parents=True)
    subprocess.run(["git", "clone", "-q", str(origin), str(clone)], check=True,
                   capture_output=True)
    pinned = git(str(clone), "rev-parse", "HEAD").stdout.strip()
    commit(str(origin), "last", days_ago=34)
    git(str(clone), "remote", "set-url", "origin", str(origin))
    code = build_console.check_distance(
        repos_root=str(tmp_path / "repos"), pins=pins(pinned), budget={"toolx": 5}, holds={})
    out = capsys.readouterr().out
    assert code == 1, out
    assert "the pin was made 40 days ago and the tool has not moved for 34 days" in out
    assert "nothing is chasing it" in out
