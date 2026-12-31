"""A green line must say which half of the guard ran.

The citation guard answers two questions: does each citation name the tool's pin (no clone
needed), and what does the record at the pin state (a clone needed). On 2027-01-01 its success
line claimed both while SOCSUITE_REPOS pointed at a directory with no clone in it.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "scripts"))

import check_citations_at_pin as guard  # noqa: E402


def figures(tmp_path, cited):
    path = tmp_path / "figures.json"
    path.write_text(json.dumps({"tools": {"loghawk": {
        "source": {"repo": "Samrudh2006/loghawk", "commit": "7" * 40},
        "jsonld": [{"name": "x", "value": "1",
                    "sources": [{"commit": cited, "path": "results/figures.json"}]}]}}}))
    return str(path)


def run(monkeypatch, tmp_path, repos, cited):
    monkeypatch.setattr(guard, "FIGURES", figures(tmp_path, cited))
    monkeypatch.setattr(guard, "REPOS", str(repos))
    return guard.main()


def test_with_no_clone_the_green_line_says_which_half_ran(monkeypatch, tmp_path, capsys):
    repos = tmp_path / "empty"
    repos.mkdir()
    assert run(monkeypatch, tmp_path, repos, "7" * 40) == 0
    out = capsys.readouterr().out
    assert "no clone of any tool was read" in out, out


def test_with_a_clone_the_line_is_the_whole_claim(monkeypatch, tmp_path, capsys):
    repos = tmp_path / "repos"
    (repos / "loghawk").mkdir(parents=True)
    assert run(monkeypatch, tmp_path, repos, "7" * 40) == 0
    out = capsys.readouterr().out
    assert "every citation names the commit its tool is pinned at" in out
    assert "no clone" not in out, out
