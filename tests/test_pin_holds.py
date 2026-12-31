"""A hold has to be readable from the page, and readable without a clone.

On 2027-01-01 pramana's hold existed in PIN_HOLD, was reported by the figures job, and was
invisible on the live page: the hub at 13803ee said nothing about a hold while the row served
numbers measured at a pin its tool had moved 40 commits past. The sentence had been derived
from whichever clone the generator found, so a clone nobody had fetched returned "" and the
hold vanished from a page that was then deployed. These cases plant that fault: a held pin whose
cell carries no hold sentence must be rewritten, and the sentence must not depend on a clone.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import build_console  # noqa: E402
import build_proofs  # noqa: E402
import check_figures_against_head as guard  # noqa: E402

TOOL = "pramana"
PIN = "a202f3bf9af75722fb4e5f90afdaee2876ade2fe"
HOLD = {"held_since": "2027-01-01",
        "reason": "the row serves the figures measured at a202f3b",
        "unblocked_by": "its scenario set is settled for an hour, or 09:00 IST on 2027-01-01",
        "page": "its scenario set is still growing, so these are the numbers measured at the "
                "pin; releases when the set settles for an hour or at 09:00 IST on 2027-01-01, "
                "whichever comes first"}


def tools():
    return {TOOL: {"source": {"commit": PIN}}}


def proofs():
    return {TOOL: {"commit": "0" * 40, "proved_at": "2026-12-31"}}


def page(cell='<span class="pin">pinned a202f3b</span>'):
    return "<table><tr><td>%s</td></tr></table>" % cell


def rewrite(monkeypatch, html, hold=HOLD):
    monkeypatch.setattr(build_proofs, "PIN_HOLD", {TOOL: hold} if hold else {})
    return build_proofs.rewrite(html, proofs(), tools())


def test_a_held_pin_states_the_hold_and_its_condition(monkeypatch):
    out, changed = rewrite(monkeypatch, page())
    assert changed == 1, out
    assert "held since 2027-01-01:" in out, out
    assert "releases when the set settles for an hour or at 09:00 IST on 2027-01-01" in out, out


def test_the_hold_sentence_is_the_same_in_every_clone(monkeypatch):
    # No clone is consulted: the sentence is a function of PIN_HOLD alone, so a generator run
    # in an unfetched tree writes the same bytes as one run with fresh clones. The fault this
    # replaces read the tool's origin/main out of the clone at hand.
    first, _ = rewrite(monkeypatch, page())
    second, _ = rewrite(monkeypatch, first)
    assert first == second
    assert not hasattr(build_proofs, "held_head"), "a clone read is back in the hold sentence"


def test_a_held_cell_that_already_carries_the_sentence_is_left_alone(monkeypatch):
    once, _ = rewrite(monkeypatch, page())
    _, changed = rewrite(monkeypatch, once)
    assert changed == 0, once


def test_the_hold_sentence_survives_the_cells_permitted_shape(monkeypatch):
    out, _ = rewrite(monkeypatch, page(
        '<span class="pin">pinned a202f3b, reproduced here with python3 pramana.py scenarios'
        ' &middot; figures re-measured 2026-12-31</span>'))
    cell = out.split('<span class="pin">')[1].split("</span>")[0]
    assert build_proofs.CELL.match(cell), cell
    assert "held since 2027-01-01:" in cell, cell


def test_a_cell_may_not_carry_a_third_thing():
    # CELL is matched against a cell's contents, which is what --check hands it.
    ok = 'pinned a202f3b &middot; held since 2027-01-01: it is held'
    assert build_proofs.CELL.match(ok), ok
    # A second provenance clause smuggled into the hold sentence is a third thing, and the
    # sentence may not carry the separator that would let one hide there.
    third = ('pinned a202f3b &middot; held since 2027-01-01: it is held'
             ' &middot; figures re-measured 2026-12-31')
    assert not build_proofs.CELL.match(third), third


def test_a_held_pin_that_compared_nothing_is_a_refusal():
    line, refusal = guard.hold_line(TOOL, "", compared=False)
    assert refusal is True, line
    assert "cannot decide" in line and TOOL in line, line


def test_a_held_pin_whose_record_agrees_gets_a_release_note():
    line, refusal = guard.hold_line(TOOL, "4a1d6a8", compared=True)
    assert refusal is False, line
    assert "release it" in line and "4a1d6a8" in line, line


def test_a_hold_no_clone_can_confirm_exits_three(monkeypatch, tmp_path):
    # The end-to-end shape of the fault: the tool is held, no clone is here, and the guard used
    # to print "0 figure(s) held" and exit 0 - a check that examined nothing reporting success.
    figures = tmp_path / "figures.json"
    figures.write_text('{"tools": {"%s": {"source": {"commit": "%s"}, '
                       '"jsonld": [{"name": "x", "value": "1"}]}}}' % (TOOL, PIN))
    monkeypatch.setattr(guard, "FIGURES", str(figures))
    monkeypatch.setattr(guard, "REPOS", str(tmp_path / "repos"))
    (tmp_path / "repos" / TOOL).mkdir(parents=True)   # a directory, not a clone
    monkeypatch.setattr(build_console, "PIN_HOLD", {TOOL: HOLD})
    assert guard.main() == 3


def test_an_unheld_tool_with_no_clone_still_passes(monkeypatch, tmp_path):
    # The refusal is for holds only: an unheld pin with no clone prints that it could not be
    # read, which is a report, and the row is not claiming to be behind on purpose.
    figures = tmp_path / "figures.json"
    figures.write_text('{"tools": {"%s": {"source": {"commit": "%s"}, '
                       '"jsonld": [{"name": "x", "value": "1"}]}}}' % (TOOL, PIN))
    monkeypatch.setattr(guard, "FIGURES", str(figures))
    monkeypatch.setattr(guard, "REPOS", str(tmp_path / "repos"))
    (tmp_path / "repos" / TOOL).mkdir(parents=True)
    monkeypatch.setattr(build_console, "PIN_HOLD", {})
    assert guard.main() == 0


def test_a_repos_directory_with_no_clones_in_it_is_a_refusal(monkeypatch, tmp_path, capsys):
    # The land.json fault of 2027-01-01: SOCSUITE_REPOS pointed at a directory that exists and
    # holds no clone, every tool reported "no clone here", and the guard exited 0.
    figures = tmp_path / "figures.json"
    figures.write_text('{"tools": {"%s": {"source": {"commit": "%s"}, '
                       '"jsonld": [{"name": "x", "value": "1"}]}}}' % (TOOL, PIN))
    monkeypatch.setattr(guard, "FIGURES", str(figures))
    monkeypatch.setattr(guard, "REPOS", str(tmp_path / "empty"))
    (tmp_path / "empty").mkdir()
    monkeypatch.setattr(build_console, "PIN_HOLD", {})
    assert guard.main() == 3
    assert "no clone of any tool is under" in capsys.readouterr().err
