"""An SVG is neither a page nor an image, so no existing guard read the numbers in it.

These tests pin the two failures the check exists to separate, and the fact that it is
claims-driven: a picture with no claim gets an advisory list, not a failure, because a check
that guesses which figure a drawn number belongs to cries wolf (its first version reported 115
stale numbers in loghawk, almost all axis ticks and rule ids).
"""

import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SCRIPT = os.path.join(ROOT, "scripts", "check_svg_claims.py")


def git(repo, *args):
    return subprocess.run(["git", "-C", repo] + list(args), capture_output=True, text=True)


def make_repo(tmp_path, svg_text, figures, claims=None):
    repo = str(tmp_path / "r")
    os.makedirs(os.path.join(repo, "docs"))
    os.makedirs(os.path.join(repo, "results"))
    git(repo, "init", "-q")
    git(repo, "config", "user.email", "t@example.com")
    git(repo, "config", "user.name", "t")
    open(os.path.join(repo, "docs", "header.svg"), "w").write(
        '<svg><text>%s</text></svg>' % svg_text)
    json.dump({"figures": figures}, open(os.path.join(repo, "results", "figures.json"), "w"))
    if claims is not None:
        json.dump(claims, open(os.path.join(repo, "docs", "svg-claims.json"), "w"))
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "one")
    git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    return repo


def check(repo, *args):
    return subprocess.run([sys.executable, SCRIPT, "--repo", repo] + list(args),
                          capture_output=True, text=True)


def test_a_claimed_number_the_entry_no_longer_says_is_stale(tmp_path):
    repo = make_repo(tmp_path, "29 of 29 packs", [{"name": "Packs verified", "value": "27 of 29"}],
                     {"docs/header.svg": ["Packs verified"]})
    result = check(repo)
    assert result.returncode != 0
    assert "STALE" in result.stdout


def test_a_number_no_claim_accounts_for_is_unclaimed(tmp_path):
    repo = make_repo(tmp_path, "29 of 29 packs 210 of 29", [{"name": "Packs verified", "value": "29 of 29"}],
                     {"docs/header.svg": ["Packs verified"]})
    result = check(repo)
    assert result.returncode != 0
    assert "UNCLAIMED" in result.stdout


def test_without_a_claim_it_cannot_decide(tmp_path):
    # This test used to require exit 0 and the word "advisory": a picture drawing a number
    # with no claims file to own it reported success in the words "this is not a pass". The
    # two states are different - nothing drawn is a pass, something drawn and unowned is
    # cannot-decide - and this is the second.
    repo = make_repo(tmp_path, "29 of 29 packs", [{"name": "Packs verified", "value": "27 of 29"}])
    result = check(repo)
    assert result.returncode == 3, result.stdout
    assert "CANNOT DECIDE" in result.stdout
    assert "docs/header.svg" in result.stdout


def test_the_pass_line_states_how_many_numbers_it_compared(tmp_path):
    repo = make_repo(tmp_path, "29 of 29 packs", [{"name": "Packs verified", "value": "29 of 29"}],
                     {"docs/header.svg": ["Packs verified"]})
    result = check(repo)
    assert result.returncode == 0, result.stdout
    assert "number(s) checked" in result.stdout
    assert " 0 number(s) checked" not in result.stdout


def test_a_claims_file_that_compares_nothing_fails(tmp_path):
    # A claims file that names no drawn number (here it claims a different SVG) is a guard
    # watching nothing, and it must fail rather than print ok.
    repo = make_repo(tmp_path, "no figures here", [{"name": "Packs verified", "value": "29 of 29"}],
                     {"docs/other.svg": ["Packs verified"]})
    result = check(repo)
    assert result.returncode != 0
    assert "EXAMINED NOTHING" in result.stdout


def test_a_tree_that_draws_no_number_says_there_is_nothing_to_check(tmp_path):
    # The honest pass, and the state kavacham is in: a tree whose pictures state no number
    # has nothing for a claims file to own. It has to say so, or a reader cannot tell it from
    # a guard that watched nothing.
    # One figure exists, so the tree is readable; the picture simply states no number, which
    # is the state where "nothing to check" is the honest answer.
    repo = make_repo(tmp_path, "a page with no figure drawn",
                     [{"name": "Packs verified", "value": "29 of 29"}])
    result = check(repo)
    assert result.returncode == 0, result.stdout
    assert "nothing to check" in result.stdout
    assert "no SVG in this tree states a number" in result.stdout


def test_a_trailing_zero_value_matches_the_zero_it_draws(tmp_path):
    # loghawk's coverage figure says 0.000 and its picture says "0 of 11": one number, two
    # spellings. Comparing literals called it stale and unclaimed in the same run.
    repo = make_repo(tmp_path, "0 of 11 held-out techniques caught",
                     [{"name": "Held-out techniques caught", "value": "0 of 11"}],
                     {"docs/header.svg": ["Held-out techniques caught"]})
    result = check(repo)
    assert result.returncode == 0, result.stdout


def test_a_number_drawn_under_another_label_fails(tmp_path):
    # The failure the README check calls "right number, wrong column", one layer out: the figure
    # exists and the picture draws it, but not with the label the claim names.
    svg = ('<svg><g><text>29 of 29</text><text>KITS DETECTED</text></g>'
           '<g><text>12 of 29</text><text>CASE PACKS VERIFY</text></g></svg>')
    repo = make_repo(tmp_path, svg, [{"name": "Packs verified", "value": "12 of 29"}],
                     {"docs/header.svg": [{"figure": "Packs verified", "label": "KITS DETECTED"}]})
    result = check(repo)
    assert result.returncode != 0
    assert "WRONG LABEL" in result.stdout


def test_a_number_with_its_label_passes(tmp_path):
    svg = ('<svg><g><text>29 of 29</text><text>KITS DETECTED</text></g>'
           '<g><text>12 of 29</text><text>CASE PACKS VERIFY</text></g></svg>')
    repo = make_repo(tmp_path, svg, [{"name": "Packs verified", "value": "12 of 29"}],
                     {"docs/header.svg": [{"figure": "Packs verified", "label": "CASE PACKS VERIFY"}]})
    result = check(repo)
    assert result.returncode == 0, result.stdout


def test_a_scale_lets_milliseconds_be_claimed_as_seconds(tmp_path):
    svg = '<svg><g><text>2.16</text><text>LOAD TIME</text></g></svg>'
    repo = make_repo(tmp_path, svg, [{"name": "Load time", "value": "2161.4 ms"}],
                     {"docs/header.svg": [{"figure": "Load time", "label": "LOAD TIME",
                                           "scale": 0.001}]})
    result = check(repo)
    assert result.returncode == 0, result.stdout
