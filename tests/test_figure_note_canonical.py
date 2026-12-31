"""A figure whose value moved must not leave the old number on the page beside the new one.

On 2027-01-01 pramana's labelled corpus grew from 11 scenarios to 13, the pin moved with it,
and the hub row then carried both: `<b>11 of 11</b> Planted scenarios caught` with the note,
and `<b>13 of 13</b>` without. The writer keyed its span by value and name, so once the value
moved it annotated the new span and never looked for the old one. A reader met two numbers for
one figure, and the stale one carried the condition, so it read as the annotated value.
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import check_figure_notes  # noqa: E402
import collect_figure_notes  # noqa: E402

ROW = (
    '<tr><td class="nm"><b>Pramana</b></td><td>what it does</td><td class="fg">'
    '<span class="f"><b>%s</b> Planted scenarios caught<i class="nt">- the old note</i></span>'
    '<span class="f"><b>%s</b> Planted scenarios caught</span>'
    '</td><td class="lk"><a href="https://github.com/Samrudh2006/pramana">repo</a></td></tr>'
)


def doc_with(value):
    return {"tools": {"pramana": {
        "source": {"repo": "Samrudh2006/pramana", "commit": "0" * 40,
                   "path": "results/measurement.json"},
        "jsonld": [{"name": "Planted scenarios caught", "value": value, "note": "the new note"}],
    }}}


def test_the_stale_span_is_dropped_and_the_current_one_keeps_the_note():
    html = ROW % ("11 of 11", "13 of 13")
    out, changed = collect_figure_notes.render(doc_with("13 of 13"), html)
    assert changed
    assert "11 of 11" not in out, out
    assert out.count("Planted scenarios caught") == 1, out
    assert "13 of 13" in out and "the new note" in out, out


def test_the_check_names_a_row_that_states_two_values():
    html = ROW % ("11 of 11", "13 of 13")
    problems = check_figure_notes.value_problems(doc_with("13 of 13"), html)
    assert problems, "a row stating two values for one figure must be reported"
    assert "11 of 11" in " ".join(problems), problems


def test_a_row_that_states_the_recorded_value_once_is_clean():
    html = ('<tr><td class="fg"><span class="f"><b>13 of 13</b> Planted scenarios caught'
            '<i class="nt">- the new note</i></span></td>'
            '<td class="lk"><a href="https://github.com/Samrudh2006/pramana">repo</a></td></tr>')
    assert check_figure_notes.value_problems(doc_with("13 of 13"), html) == []
