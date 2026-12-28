"""The deployed hub's pins must be the ones figures.json records.

The repository can be right while the page a visitor loads is a deploy behind, and the pin
is the one string on that page whose whole value is being fetchable. So the live check reads
it from the deployed copy. These tests prove it reads it at all.
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from scripts.check_live import live_pin_problems  # noqa: E402


def figures():
    return json.load(open(os.path.join(ROOT, "figures.json"), encoding="utf-8"))


def row(name, pin):
    return ('<td class="nm"><b>%s</b></td><td>what it does</td>'
            '<td class="fg"><span class="f"><b>1</b> something</span>'
            '<span class="pin">pinned %s</span></td>' % (name, pin))


def test_the_repositorys_own_page_passes():
    html = open(os.path.join(ROOT, "index.html"), encoding="utf-8").read()
    assert live_pin_problems(html) == []


def test_a_deployed_page_one_deploy_behind_fails():
    """A page still serving an older pin is the case this exists for."""
    fig = figures()
    old = fig["tools"]["loghawk"]["source"]["commit"]
    html = row("LogHawk", "0a1c0de")
    problems = live_pin_problems(html)
    assert problems, "a deployed pin that is not the recorded commit must fail"
    loghawk = [p for p in problems if "loghawk" in p.lower()]
    assert loghawk and old in loghawk[0], loghawk or problems


def test_a_deployed_page_with_no_pin_at_all_fails():
    html = '<td class="nm"><b>LogHawk</b></td><td>what it does</td><td class="fg">no pin here</td>'
    assert live_pin_problems(html), "a row with no pin on the deployed page must fail"


def test_the_whole_page_missing_every_row_fails():
    assert live_pin_problems("<html><body>an error page</body></html>")
