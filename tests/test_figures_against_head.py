"""The comparison against a tool's HEAD may bridge four things, and must refuse the fifth.

Written down because of what the bridges cost: a normaliser wide enough to save a row from a
false red will also make a genuinely moved number look unchanged, and then the guard prints
"ok" over the exact drift it exists to find. Each bridge is tested from both sides - the value
it is meant to rescue, and the near-miss it must not.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "scripts"))

import check_figures_against_head as guard  # noqa: E402


def test_exact_value_agrees():
    assert guard.bridge("71", "71") == "exact"
    assert guard.bridge("18,825 in 1,322 files", "18,825") == "exact"


def test_the_hub_may_round_the_record_to_the_decimals_it_prints():
    # 2,161 in the row against 2,161.4 in the record; the row prints whole milliseconds
    assert guard.bridge("2,161 ms", "2161.4") == "rounded"
    assert guard.bridge("10.4%", "0.1042") == "percent-fraction"


def test_percentage_against_fraction_carries_the_rows_rounding():
    # 0.0179 scaled is 1.79, which the row prints as 1.8%: the bridge has to round, and this is
    # exactly where a comparison silently agrees with a stale number if the rounding is loose
    assert guard.bridge("1.8% on 12 FLEURS-en clips", "0.0179") == "percent-fraction"


def test_a_moved_percentage_is_not_rescued_by_the_rounding():
    # 0.0185 scales to 1.85, which rounds to 1.9 and not to the 1.8 the row prints
    assert guard.bridge("1.8% on 12 FLEURS-en clips", "0.0185") is None


def test_parts_against_total_agrees_only_when_the_parts_add_up():
    assert guard.bridge("50 attack probes plus 6 controls", "56") == "parts-total"
    assert guard.bridge("50 attack probes plus 6 controls", "57") is None


def test_a_moved_count_is_a_disagreement():
    assert guard.bridge("26 of 50 attack probes", "27") is None
    assert guard.bridge("87 of 18,825 (0.5%) across 699 ordinary files", "88") is None
    assert guard.bridge("9 of 150 (6.0%)", "10") is None


def test_a_denominator_that_moved_is_a_disagreement():
    # the numerator still matches, so only the denominator can carry the drift
    assert guard.bridge("26 of 50 attack probes", "26 of 51") is None


def test_every_bridge_used_is_one_of_the_written_down_four():
    cases = [("71", "71"), ("2,161 ms", "2161.4"), ("1.8%", "0.0179"),
             ("50 attack probes plus 6 controls", "56")]
    used = {guard.bridge(hub, record) for hub, record in cases}
    assert used <= set(guard.BRIDGES)
    assert used == set(guard.BRIDGES)


def test_a_record_with_no_number_is_not_bridged():
    assert guard.bridge("1.8%", "") is None
    assert guard.bridge("1.8%", "not measured") is None


def test_a_record_entry_is_found_by_its_own_name_when_the_hub_name_is_gone():
    # overmatch's record dropped its hub_names between two heads; without the name step all
    # five rows read as "no record at HEAD", which looks like a gap in the tool and is not one
    entries = [{"name": "Rules matching an ordinary file", "value": "87"},
               {"name": "Rules linted", "value": "18,825"}]
    figure = {"name": "Rules matching an ordinary file", "value": "87 of 18,825 (0.5%)"}
    assert guard.entry_for(entries, figure)["value"] == "87"


def test_a_hub_name_wins_over_the_record_name():
    entries = [{"name": "Rules matching an ordinary file", "value": "87"},
               {"name": "internal", "hub_name": "Rules matching an ordinary file",
                "value": "88"}]
    figure = {"name": "Rules matching an ordinary file", "value": "87 of 18,825 (0.5%)"}
    assert guard.entry_for(entries, figure)["value"] == "88"
