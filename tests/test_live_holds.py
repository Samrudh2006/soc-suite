"""The live check asks two questions, and a hold only answers one of them.

On 2026-12-30 the live job went red because loghawk's published facts page no longer stated
the 1.7 the hub publishes - which is the hold working, not a fault. A check that fires on its
own exemption teaches people to ignore red, so the check is split: the hub against its own
record is never exempt, and the tool's live page against the pinned figure is drift that a
hold explains.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "scripts"))

from scripts import sync_figures  # noqa: E402


def tools():
    return {
        "loghawk": {
            "source": {"repo": "Samrudh2006/loghawk", "path": "docs/facts.html"},
            "probe": ["1.7"],
            "phrases": {"facts.html": []},
            "jsonld": [],
        }
    }


def run(monkeypatch, page, holds):
    monkeypatch.setattr(sync_figures, "fetch", lambda url, stamp: page)
    monkeypatch.setitem(sync_figures.__dict__, "PIN_HOLD", holds)
    problems, notes = [], []
    # the hold table is read inside check_live from build_console, so patch it there
    import build_console
    monkeypatch.setattr(build_console, "PIN_HOLD", holds)
    sync_figures.check_live(tools(), problems, notes)
    return problems, notes


def test_a_live_page_that_states_the_pinned_figure_is_quiet(monkeypatch):
    problems, notes = run(monkeypatch, "alerts per 1,000 events: 1.7", {})
    assert problems == [] and notes == []


def test_a_held_pin_reports_the_drift_as_a_line_not_a_failure(monkeypatch):
    hold = {"loghawk": {"held_since": "2026-12-30", "reason": "the tool moved to 1.8",
                        "unblocked_by": "a green sha that states 1.8 everywhere"}}
    problems, notes = run(monkeypatch, "alerts per 1,000 events: 1.8", hold)
    assert problems == [], problems
    assert len(notes) == 1 and "held since 2026-12-30" in notes[0]
    assert "releases when a green sha that states 1.8 everywhere" in notes[0]


def test_an_unheld_pin_that_drifted_fails_and_names_the_two_answers(monkeypatch):
    problems, notes = run(monkeypatch, "alerts per 1,000 events: 1.8", {})
    assert notes == []
    assert len(problems) == 1 and "re-pin it" in problems[0] and "record a hold" in problems[0]
