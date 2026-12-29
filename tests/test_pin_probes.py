"""A pin probe has to be able to answer, and to answer about the field it names.

Six of the sixteen rows carried no probe value until tonight, so when their source file
moved the check said "no value is recorded to check it against" and the summary line read
0 stale. Three numbers had moved inside those six rows. These tests pin the two things
that made the probes usable: a JSON path resolves to a value, and a path that is not
there says so instead of reading as a null.
"""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

from check_pins import walk_json  # noqa: E402

DOC = '{"hosts": {"reachable": 24, "listed": 24}, "grades": {"A+": 13}, "rows": [{"n": 1}]}'


def test_a_path_resolves_to_its_value():
    assert walk_json(DOC, "hosts.reachable") == 24
    assert walk_json(DOC, "grades.A+") == 13
    assert walk_json(DOC, "rows.0.n") == 1


def test_a_missing_path_is_not_a_null():
    # The distinction the check turns on: a field that moved is stale, a null is a value.
    assert walk_json(DOC, "hosts.gone") == "<absent>"
    assert walk_json(DOC, "no.such.path") == "<absent>"
    assert walk_json('{"a": null}', "a") is None


def test_a_file_that_is_not_json_says_so():
    assert walk_json("# a markdown file\n", "a.b") == "<not JSON>"


def test_every_row_can_now_be_checked():
    import json
    figures = json.load(open(os.path.join(ROOT, "figures.json"), encoding="utf-8"))
    silent = [tool for tool, spec in figures["tools"].items()
              if not spec.get("probe") and not spec.get("probe_json")]
    assert silent == [], "rows with no probe value: %s" % (silent,)


def test_a_probe_on_a_data_file_is_not_fetched_from_pages():
    """The live check fetches a tool's page only when the page is the pinned source.

    chainfish's row was the first to carry a probe against a data file
    (results/figures.json), and the next deploy gate failed on that file's 404 from
    Pages. A data file is read out of git by --verify-repos; asking Pages for it is
    asking for something that was never published.
    """
    import json
    figures = json.load(open(os.path.join(ROOT, "figures.json"), encoding="utf-8"))
    live = [tool for tool, spec in figures["tools"].items()
            if (spec.get("probe") or spec.get("probe_json"))
            and spec["source"]["path"].lower().endswith((".html", ".md"))]
    assert "chainfish" not in live, "chainfish's source is a data file, not a page"
    assert "loghawk" in live, "loghawk's source is a published page and must stay checked"
