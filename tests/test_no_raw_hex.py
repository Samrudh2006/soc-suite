"""A colour literal used where a token belongs is a colour no guard can check.

This is the same class of defect as a pin that drifts: the value is real, it is
on the page, and nothing can tell you it moved. The rule is narrow - a literal
is allowed where the palette is defined, nowhere else - so the test is the rule.
"""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from scripts import check_no_raw_hex  # noqa: E402


def test_every_page_paints_through_a_token():
    offenders = {os.path.relpath(path, ROOT): check_no_raw_hex.offenders(path)
                 for path in check_no_raw_hex.pages()}
    offenders = {path: hits for path, hits in offenders.items() if hits}
    assert not offenders, "colour literals used where a token belongs: %s" % (
        {path: hits[:3] for path, hits in offenders.items()})


def test_the_rule_allows_a_literal_where_the_palette_is_defined():
    # The check must not be a blanket ban: the token block is where values live.
    assert check_no_raw_hex.DEFINITION.search(":root { --ink:#14181d; }")
    assert check_no_raw_hex.HEX.search("body { color:#14181d }")
