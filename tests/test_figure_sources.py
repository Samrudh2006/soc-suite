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


def test_a_figure_without_its_own_sources_uses_the_tool_source():
    sources = sync_figures.figure_sources("loghawk", TOOL, {"name": "x", "value": "1"})
    assert sources == [TOOL["source"]]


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
