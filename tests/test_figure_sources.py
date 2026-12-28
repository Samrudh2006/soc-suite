"""A published figure has to be stated by a file, or the hub is its only witness.

Three of loghawk's ten figures were published from a facts page that does not
contain them: the numbers are real, the pin was real, and no file said them out
loud. A figure may legitimately live in more than one place, so a figure carries a
list of sources and passes when any one of them states it - but a source that is
named and does not state it is a failure, not a shrug.
"""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from scripts import sync_figures  # noqa: E402

TOOL = {"source": {"repo": "Samrudh2006/loghawk", "commit": "a24d0ae", "path": "facts.html"}}


def test_a_figure_that_names_no_source_is_unvouched_rather_than_inheriting_one():
    # The fallback to the tool's own source is gone: a figure that inherits its source
    # is the case where nobody chose the file that states it.
    assert sync_figures.figure_sources("loghawk", TOOL, {"name": "x", "value": "1"}) == []


def test_a_figure_may_name_more_than_one_file():
    prop = {"name": "Streaming events per second", "value": "148297",
            "sources": [{"path": "docs/STREAMING.md", "commit": "37d35e6"},
                        {"path": "eval/results.json"}]}
    sources = sync_figures.figure_sources("loghawk", TOOL, prop)
    assert [s["path"] for s in sources] == ["docs/STREAMING.md", "eval/results.json"]
    # repo and commit fall back to the tool's own when a source does not name them
    assert sources[1]["repo"] == "Samrudh2006/loghawk"
    assert sources[1]["commit"] == "a24d0ae"


def test_a_value_is_stated_with_or_without_thousands_separators():
    assert sync_figures.states("... 148,297 events per second ...", "148297")
    assert sync_figures.states('"bytes_read": 560', "560")
    assert not sync_figures.states("the page says nothing of the kind", "0.2804")


def test_a_sentence_counts_as_stated_when_its_numbers_are_all_there():
    page = "<td>18</td><td>12,590 files</td><td>ten repositories</td>"
    assert sync_figures.states(page, "18 on 12,590 files across ten repositories")
    assert not sync_figures.states("<td>18</td>", "18 on 12,590 files across ten repositories")


def test_a_file_that_states_one_figure_two_ways_is_a_failure():
    """loghawk's facts.html said 15 of 15 evaluable in its JSON-LD and 17 of 17 in its table."""
    page = ('<script type="application/ld+json">{"@graph": [{"name": "ATT&CK scenarios '
            'detected", "value": "15 of 15 evaluable"}]}</script>'
            '<tr><td>17 of 17 evaluable scenarios detected, 68 alerts</td></tr>')
    said = sync_figures.statements(page, "ATT&CK scenarios detected", "15 of 15 evaluable")
    assert "15 of 15 evaluable" in said
    assert any("17 of 17 evaluable" in s for s in said), said


def test_a_bare_number_gets_no_shape_so_it_cannot_cry_wolf():
    # "13 of 23" would match every other N of N in a file; a check that reports those
    # is a check people turn off.
    assert sync_figures.shape_of("13 of 23") is None
    assert sync_figures.shape_of("0.9628") is None
    assert sync_figures.shape_of("15 of 15 evaluable") is not None


def test_an_anchor_compares_only_numbers_of_the_figures_own_shape():
    """Under "ATT&CK captures" one row says 1.0000 coverage and the next says 1.7 alerts."""
    table = ("| MITRE ATT&CK captures | technique coverage | 1.0000 | 18 scenarios |\n"
             "| MITRE ATT&CK captures | alerts per 1,000 events | 1.7 | 68 alerts |\n")
    found = sync_figures.anchored(table, "ATT&CK captures", "1.7")
    assert found == ["1.7"], found


def test_an_anchor_still_catches_a_figure_stated_two_ways():
    page = "the page says 82.5 megabytes per second in one row\n"
    assert sync_figures.anchored(page, "megabytes per second", "76.2") == ["82.5"]


def test_a_rounded_figure_is_not_agreement_with_a_precise_one():
    # beaconhunter's README said 82 beside a run that states 82.5, and 342 beside 342.3.
    assert not sync_figures.states("throughput 82 MB/s", "82.5")
    assert not sync_figures.states("throughput 82.5 MB/s", "82")
    assert not sync_figures.states("peak memory 342 MB", "342.3")
    assert sync_figures.states("throughput 82.5 MB/s", "82.5")


def test_thousands_separators_are_the_same_number_either_way():
    assert sync_figures.states("148,297 events per second", "148297")
    assert sync_figures.states("148297 events per second", "148,297")
    assert not sync_figures.states("148,2971 events", "148,297")
