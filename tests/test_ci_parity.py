"""The CI-parity guard has to fail, not just pass.

A check that has only ever printed OK is a script that prints OK. This drives
scripts/check_ci_parity.py against a throwaway repository: one CI check the local
runner does not run (must fail), the same one declared with a reason (must pass),
the declaration going stale (must fail), and a declaration with no reason in it
(must fail).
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
        "      - run: python scripts/check_two.py --check\n")
    (tmp_path / "scripts" / "check_all.json").write_text(json.dumps({"ci_parity_exceptions": {}}))
    monkeypatch.setattr(check_ci_parity, "ROOT", str(tmp_path))
    monkeypatch.setattr(check_ci_parity, "CONFIG", str(tmp_path / "scripts" / "check_all.json"))
    monkeypatch.setattr(check_all, "ROOT", str(tmp_path))
    monkeypatch.setattr(check_all, "GUARD_DIRS", [str(tmp_path / "scripts")])
    return tmp_path


def test_a_check_ci_runs_and_the_runner_does_not_fails(repo, capsys):
    assert check_ci_parity.main([]) == 1
    assert "UNACCOUNTED check_two" in capsys.readouterr().err


def test_a_declared_check_with_a_reason_passes(repo):
    config = repo / "scripts" / "check_all.json"
    config.write_text(json.dumps({"ci_parity_exceptions": {
        "check_two": "needs the sibling repositories cloned beside this one, which the "
                     "guards job does not have"}}))
    assert check_ci_parity.main([]) == 0


def test_a_declaration_that_has_gone_stale_fails(repo, capsys):
    (repo / "scripts" / "check_two.py").write_text("print('ok')\n")
    config = repo / "scripts" / "check_all.json"
    config.write_text(json.dumps({"ci_parity_exceptions": {
        "check_two": "needs the sibling repositories cloned beside this one, which the "
                     "guards job does not have"}}))
    assert check_ci_parity.main([]) == 1
    assert "STALE check_two" in capsys.readouterr().err


def test_a_declaration_without_a_reason_fails(repo, capsys):
    config = repo / "scripts" / "check_all.json"
    config.write_text(json.dumps({"ci_parity_exceptions": {"check_two": "cannot"}}))
    assert check_ci_parity.main([]) == 1
    err = capsys.readouterr().err
    assert "THIN check_two" in err
