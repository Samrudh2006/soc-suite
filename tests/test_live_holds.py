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
    problems, notes, drift = [], [], []
    # the hold table is read inside check_live from build_console, so patch it there
    import build_console
    monkeypatch.setattr(build_console, "PIN_HOLD", holds)
    sync_figures.check_live(tools(), problems, notes, drift)
    return problems, notes, drift


def test_a_live_page_that_states_the_pinned_figure_is_quiet(monkeypatch):
    problems, notes, drift = run(monkeypatch, "alerts per 1,000 events: 1.7", {})
    assert problems == [] and notes == [] and drift == []


def test_a_held_pin_reports_the_drift_as_a_line_not_a_failure(monkeypatch):
    hold = {"loghawk": {"held_since": "2026-12-30", "reason": "the tool moved to 1.8",
                        "unblocked_by": "a green sha that states 1.8 everywhere"}}
    problems, notes, drift = run(monkeypatch, "alerts per 1,000 events: 1.8", hold)
    assert problems == [], problems
    assert len(notes) == 1 and "held since 2026-12-30" in notes[0]
    assert "releases when a green sha that states 1.8 everywhere" in notes[0]


def test_an_unheld_pin_that_drifted_is_reported_and_does_not_fail_the_gate(monkeypatch):
    """A tool's own re-measurement is drift on the hub, not a red on the hub's publish gate.

    Measured 2027-01-02: beaconhunter re-measured its facts page, and soc-suite's publish gate
    went red and froze the hub because a repository this gate does not own had committed. A gate
    that fires on another repository's commits is not measuring the hub. Drift is still reported -
    printed, written to the run summary and raised as an annotation - it just does not stop a
    deploy of a hub whose own numbers agree with the record it pins.
    """
    problems, notes, drift = run(monkeypatch, "alerts per 1,000 events: 1.8", {})
    assert notes == []
    assert problems == [], problems
    assert len(drift) == 1 and "no longer states" in drift[0] and "re-pin" in drift[0]
