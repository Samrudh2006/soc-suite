"""The reader has to read the shapes the lanes actually write, not only its author's.

Every case here is a figure the reader called wrong or could not read at all before the
shape was taught to it, and each is taken from a lane's real figures.json tonight: a
percentage where the owning field keeps the fraction, a total the hub spells out in
parts, a rate stored as a string, and a key list that is a path rather than a set of
dotted keys. A reader that understands one convention reports every other lane as broken.
"""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from scripts.figures_remote_report import (  # noqa: E402
    normalisation_kind, number_of, resolve, states, states_value,
)


def test_a_percentage_where_the_owner_keeps_the_fraction():
    # shruti publishes 0.0179 and the hub prints "1.8% on 12 FLEURS-en clips".
    assert states("1.8% on 12 FLEURS-en clips", "0.0179")
    assert states("10.4%", "0.1042")


def test_a_total_the_hub_spells_out_in_parts():
    # vajra publishes 56 and the hub writes the two groups it is made of.
    assert states("50 attack probes plus 6 controls", "56")


def test_a_number_that_really_moved_is_still_caught():
    # The tolerance above must not swallow a changed figure: keyhawk's corpus went from
    # 18 findings to 6, and 6 must not read as 18 under any of the new rules.
    assert not states("18 on 12,590 files across ten repositories at recorded HEADs", "6")
    assert not states("82.5", "82.9 MB/s")
    assert not states("9 of 9", "10 of 10")


def test_a_rate_stored_as_a_string_is_read():
    # anveshana writes "100.0%" in the file its keys point at.
    assert number_of("100.0%") == 100.0
    assert number_of("0.019") == 0.019
    assert number_of(4) == 4
    assert number_of(True) is None
    assert number_of("RC4, 3DES") is None


def test_a_percentage_entry_over_a_fraction_field():
    # phishscope publishes "1.90%" against a field holding 0.019.
    assert states_value("1.90%", 0.019)
    assert not states_value("1.90%", 0.019 * 3)


def test_a_key_list_that_is_a_path():
    document = {"summary": {"entries": 66, "matched": 65}, "rows": [{"tool": "dangle", "reported": 37}]}
    assert resolve(document, ["summary", "entries"]) == [66]
    assert resolve(document, ["rows", {"where": {"tool": "dangle"}, "take": "reported"}]) == [37]
    assert resolve(document, ["summary", "missing"]) is None


def test_a_key_list_of_dotted_keys():
    document = {"hosts": {"reachable": 24, "listed": 24}}
    assert resolve(document, ["hosts.reachable", "hosts.listed"]) == [24, 24]


def test_a_percentage_beside_a_count_is_still_phrasing():
    # The classifier's own regression, kept here so the two files tell one story.
    kind = normalisation_kind("87 of 18,825 (0.5%) across 699 ordinary files", "87")
    assert kind.startswith("compound phrasing"), kind


def test_a_count_of_labelled_entries():
    """keyhawk writes "labels#count:known-real": the number is a count of judgements.

    labels.json maps each finding's path to its label and never writes the count down, so
    a path alone cannot find it. Before this the two keyhawk count rows came back as "that
    key no longer resolves" and printed as drift against a hub that was right.
    """
    document = {"labels": {
        "a/x.py": {"label": "known-real"},
        "b/y.py": {"label": "known-real"},
        "c/z.py": {"label": "not-a-secret"},
    }}
    assert resolve(document, ["labels#count:known-real"]) == [2]
    assert resolve(document, ["labels#count:not-a-secret"]) == [1]
    assert resolve(document, ["labels#count:false-positive"]) == [0]
    assert resolve(document, ["missing#count:known-real"]) is None
