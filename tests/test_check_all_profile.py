"""The ci profile: skip by name, count what was skipped, and refuse a stale exclusion.

The point of the profile is that a build can run the guards that can run in a build and
still say, in its own verdict line, which ones it did not run and where they run instead.
That only holds if an exclusion that no longer names a guard is a failure: otherwise the
list rots into a pile of names nobody dares delete, and the verdict quietly stops meaning
anything.
"""
import os
import sys
import types

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import check_all  # noqa: E402


def _guard_names():
    return {os.path.relpath(path, check_all.ROOT) for path, _ in check_all.guards()}


def test_every_exclusion_names_a_real_guard():
    stale = sorted(name for name in check_all.CI_EXCLUSIONS if name not in _guard_names())
    assert stale == [], "exclusions naming no guard: %s" % stale


def test_every_exclusion_says_why_and_where_it_runs():
    for name, entry in check_all.CI_EXCLUSIONS.items():
        why, route = entry
        assert why.strip(), name
        assert route.strip(), name
        # a route names a file or a runner: a workflow, a script, the sweep, nightly
        assert any(token in route for token in (".yml", ".sh", ".py", "sweep", "nightly",
                                                "post-deploy")), (name, route)


def test_a_stale_exclusion_fails_the_run(monkeypatch, capsys):
    monkeypatch.setattr(check_all, "CI_EXCLUSIONS",
                        {"scripts/check_this_guard_is_gone.py": ("test", "nowhere.yml")})
    quiet = types.SimpleNamespace(returncode=0, stdout="", stderr="")
    monkeypatch.setattr(check_all.subprocess, "run", lambda *a, **k: quiet)
    monkeypatch.setattr(check_all, "_run", lambda *a, **k: quiet)
    assert check_all.run_all(verbose=False, profile="ci") == 1
    assert "no longer exists" in capsys.readouterr().err


def test_an_excluded_guard_is_skipped_and_counted(monkeypatch, capsys):
    found = check_all.guards()
    assert found, "no guards found - the fixture is dead, not the code"
    name = os.path.relpath(found[0][0], check_all.ROOT)
    monkeypatch.setattr(check_all, "guards", lambda: found[:1])
    monkeypatch.setattr(check_all, "CI_EXCLUSIONS", {name: ("test reason", "nowhere.yml")})
    quiet = types.SimpleNamespace(returncode=0, stdout="", stderr="")
    monkeypatch.setattr(check_all.subprocess, "run", lambda *a, **k: quiet)
    monkeypatch.setattr(check_all, "_run", lambda *a, **k: quiet)
    assert check_all.run_all(verbose=False, profile="ci") == 0
    out = capsys.readouterr().out
    assert "excluded %s" % name in out
    assert "0 run, 1 excluded" in out
