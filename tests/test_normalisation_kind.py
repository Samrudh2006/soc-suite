"""The report says which kind of normalisation a match needed, and the kinds stay distinct.

A classifier whose branches are carried by live data that happens not to exercise them looks
covered and is not. Both of the pairs below that no live row exercised tonight are pinned here
from numbers that did happen: shruti publishes 0.0179 and 0.1042 in its figures.json where the
hub prints 1.8% and 10.4%, so those two pairs are the unit-change branch as it occurs in the
wild. The rounding pair is the shape of a decimal printed to fewer digits, which the hub's own
beaconhunter rate has tonight.
"""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from scripts.figures_remote_report import normalisation_kind  # noqa: E402


def test_a_fraction_against_a_percentage_is_a_unit_change():
    # shruti's two live pairs: the owning field holds the fraction, the page prints the percent.
    for own, hub in (("0.0179", "1.8%"), ("0.1042", "10.4%")):
        kind = normalisation_kind(hub, own)
        assert kind.startswith("a percentage from a fraction"), (hub, own, kind)
        assert own in kind and hub in kind, "the note must name both numbers: %r" % (kind,)


def test_a_percentage_beside_a_count_is_phrasing_not_a_unit_change():
    # overmatch's live row. The owning 87 is already a count; 0.5% is a rate printed beside it.
    # Calling this a unit change would say the lane multiplied its own field to match a page.
    kind = normalisation_kind(
        "87 of 18,825 (0.5%) across 699 ordinary files - a count with its denominator, not a rate",
        "87",
    )
    assert kind.startswith("compound phrasing"), kind
    assert "rate beside it" in kind, kind
    assert "percentage from a fraction" not in kind, kind


def test_a_count_inside_a_sentence_is_phrasing():
    # dangle's live row, and loghawk's decimal-in-prose row.
    for hub, own in (
        ("37 of 66 (0.5606)", "37"),
        ("0.9883 of the 2,477 attacks that carry a payload", "0.9883"),
    ):
        kind = normalisation_kind(hub, own)
        assert kind.startswith("compound phrasing"), (hub, own, kind)
        assert "inside a sentence" in kind, (hub, own, kind)


def test_a_shortened_decimal_is_rounding():
    # The shape of beaconhunter's 76.7 against a fuller 76.71: one number each, same value.
    kind = normalisation_kind("76.7", "76.71")
    assert kind == "rounding to the digits the page shows", kind


def test_the_kinds_do_not_collapse_into_one():
    # The four pairs above must not all come back as the same string: a report that names one
    # kind for everything is the silent unit-change bucket this replaced.
    kinds = {
        normalisation_kind("1.8%", "0.0179"),
        normalisation_kind("87 of 18,825 (0.5%)", "87"),
        normalisation_kind("37 of 66", "37"),
        normalisation_kind("76.7", "76.71"),
    }
    assert len(kinds) == 4, kinds
