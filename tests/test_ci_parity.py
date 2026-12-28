"""The CI-parity guard has to fail, not just pass.

A check that has only ever printed OK is a script that prints OK. Each test here
drives scripts/check_ci_parity.py against a throwaway repository with one thing
wrong, and requires the guard to say so - or, for the covered cases, to stay quiet.
"""
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import check_all  # noqa: E402
import check_ci_parity  # noqa: E402


@pytest.fixture
def repo(tmp_path, monkeypatch):
    (tmp_path / ".github" / "workflows").mkdir(parents=True)
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts" / "check_one.py").write_text("print('ok')\n")
    (tmp_path / ".github" / "workflows" / "ci.yml").write_text(
        "jobs:\n  x:\n    steps:\n"
        "      - run: python scripts/check_one.py\n"
        "      - run: python scripts/emit_two.py --check\n")
    (tmp_path / "scripts" / "check_all.json").write_text(json.dumps({"ci_parity_exceptions": {}}))
    monkeypatch.setattr(check_ci_parity, "ROOT", str(tmp_path))
    monkeypatch.setattr(check_ci_parity, "CONFIG", str(tmp_path / "scripts" / "check_all.json"))
    monkeypatch.setattr(check_all, "ROOT", str(tmp_path))
    monkeypatch.setattr(check_all, "GUARD_DIRS", [str(tmp_path / "scripts")])
    return tmp_path


def declare(repo, entries):
    (repo / "scripts" / "check_all.json").write_text(
        json.dumps({"ci_parity_exceptions": entries}))


def test_a_check_ci_runs_and_nothing_local_runs_fails(repo, capsys):
    assert check_ci_parity.main([]) == 1
    assert "UNACCOUNTED emit_two" in capsys.readouterr().err


def test_a_declared_check_with_a_reason_passes(repo):
    declare(repo, {"emit_two": "needs the sibling repositories cloned beside this one, which "
                               "the guards job does not have"})
    assert check_ci_parity.main([]) == 0


def test_a_builder_run_from_a_test_counts_as_covered(repo):
    (repo / "tests").mkdir()
    (repo / "tests" / "test_two.py").write_text(
        "import subprocess, sys\n"
        "subprocess.run([sys.executable, 'scripts/emit_two.py', '--check'])\n")
    assert check_ci_parity.main([]) == 0


def test_a_builder_run_from_a_guard_counts_as_covered(repo):
    (repo / "scripts" / "check_three.py").write_text(
        "import subprocess, sys\n"
        "subprocess.run([sys.executable, 'scripts/emit_two.py', '--check'])\n")
    assert check_ci_parity.main([]) == 0


def test_a_script_naming_its_own_check_flag_is_not_evidence(repo, capsys):
    (repo / "scripts" / "emit_two.py").write_text(
        "import argparse\nap = argparse.ArgumentParser()\n"
        "ap.add_argument('--check', action='store_true')\n")
    assert check_ci_parity.main([]) == 1
    assert "UNACCOUNTED emit_two" in capsys.readouterr().err


def test_a_variant_flag_is_unproven_rather_than_covered(repo, capsys):
    (repo / "tests").mkdir()
    (repo / "tests" / "test_two.py").write_text(
        "import subprocess, sys\n"
        "subprocess.run([sys.executable, 'scripts/emit_two.py', '--check-local'])\n")
    assert check_ci_parity.main([]) == 1
    assert "UNPROVEN emit_two" in capsys.readouterr().err


def test_a_declaration_that_has_gone_stale_fails(repo, capsys):
    (repo / "scripts" / "check_four.py").write_text("print('ok')\n")
    (repo / ".github" / "workflows" / "ci.yml").write_text(
        "jobs:\n  x:\n    steps:\n      - run: python scripts/check_four.py\n")
    declare(repo, {"check_four": "this one used to need a corpus that is not in the checkout"})
    assert check_ci_parity.main([]) == 1
    assert "STALE check_four" in capsys.readouterr().err


def test_a_declaration_without_a_reason_fails(repo, capsys):
    declare(repo, {"emit_two": "cannot"})
    assert check_ci_parity.main([]) == 1
    assert "THIN emit_two" in capsys.readouterr().err


def test_a_check_outside_scripts_is_seen(repo, capsys):
    """bench/ and tools/ count too: a check the runner misses there must not be invisible."""
    (repo / "bench").mkdir()
    (repo / ".github" / "workflows" / "ci.yml").write_text(
        "jobs:\n  x:\n    steps:\n      - run: python3 bench/render_measurements.py --check\n")
    assert check_ci_parity.main([]) == 1
    assert "UNACCOUNTED render_measurements" in capsys.readouterr().err
