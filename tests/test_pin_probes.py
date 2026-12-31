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


# --- the three forms -------------------------------------------------------------
# A probe used to be an equality, always. That is right for a promise the tool makes -
# a budget, a grade, a zero false positives - and wrong for a measurement, because a new
# capture moves it and the pin then reads as broken. ioctrace on 2026-12-31: 118 was the
# previous capture's number, held in a dated sibling file, and the equality called the
# right value wrong. So a probe now states which of the three things it is.

from check_pins import probe_problem  # noqa: E402


def test_a_measurement_may_move_and_a_promise_may_not():
    measured = {"path": "hosts.reachable", "has": True, "kind": "integer"}
    promised = {"path": "hosts.reachable", "equals": 24}
    moved = '{"hosts": {"reachable": 25}}'
    assert probe_problem(measured, moved) is None, "a measurement that moved is not a fault"
    assert probe_problem(promised, moved) is not None, "a promise that moved is the fault"


def test_a_measurement_must_still_be_the_kind_it_names():
    measured = {"path": "hosts.reachable", "has": True, "kind": "integer"}
    assert probe_problem(measured, '{"hosts": {"reachable": "24"}}') is not None
    assert probe_problem(measured, '{"hosts": {}}') is not None
    assert probe_problem(measured, "not json at all") is not None


def test_a_monotone_count_may_grow_and_must_not_shrink():
    """A rubric size is a promise about a direction, not about a number.

    Adding a check is fine; a check disappearing is the fault. Lowering the fixture by one
    is the case that has to fail, and it is the case an equality would have failed for the
    wrong reason - it would also have failed when a check was added.
    """
    floor = {"path": "hosts.reachable", "at_least": 24, "kind": "integer"}
    assert probe_problem(floor, '{"hosts": {"reachable": 25}}') is None, "growing must pass"
    assert probe_problem(floor, '{"hosts": {"reachable": 24}}') is None, "equal to the floor"
    assert probe_problem(floor, '{"hosts": {"reachable": 23}}') is not None, "shrinking must fail"


def test_a_probe_states_exactly_one_form():
    """The guard that keeps the class from coming back.

    A row that states no form cannot say what it asserts, and a row that states two has
    two meanings and will be read as whichever the reader prefers.
    """
    text = '{"hosts": {"reachable": 24}}'
    assert probe_problem({"path": "hosts.reachable"}, text) is not None, "no form"
    assert probe_problem({"path": "hosts.reachable", "equals": 24, "has": True,
                          "kind": "integer"}, text) is not None, "two forms"
    assert probe_problem({"path": "hosts.reachable", "has": True, "kind": "integer"},
                         text) is None


def test_every_row_states_one_form():
    import json
    figures = json.load(open(os.path.join(ROOT, "figures.json"), encoding="utf-8"))
    for tool, spec in figures["tools"].items():
        for probe in spec.get("probe_json") or []:
            forms = [f for f in ("equals", "has", "at_least") if f in probe]
            assert len(forms) == 1, "%s %s states %s" % (tool, probe["path"], forms)
            if forms[0] != "equals":
                assert probe.get("kind"), "%s %s has no kind" % (tool, probe["path"])
