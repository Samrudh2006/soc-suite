"""The prose-number gate reads the commit it names, not a branch.

The fault this file exists for was real: the recovered prose was filtered against each tool's
measurement file at `origin/main` while the report's table is built at the pin, so a sentence
could be kept by a commit the hub does not publish. PhishScope's own page says precision 0.953
at main today and 0.967 at the pin the hub publishes, which makes it the one file here where
the two readings differ - so these tests ask the gate for a number at the pin and prove the
same quote at main would not have passed.
"""

from __future__ import annotations

import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import check_prose_numbers as prose  # noqa: E402

PIN = "88abd5e"
PIN_SOURCE = "PhishScope@%s:docs/facts.html" % PIN
PIN_QUOTE = "<td>OpenPhish public feed</td><td>300</td>"


def phishscope():
    clone = prose.notes.repo_for("phishscope")
    if not clone:
        pytest.skip("no PhishScope clone here; SOCSUITE_REPOS names where the clones live")
    return clone


def test_a_quote_at_the_pin_is_verified():
    phishscope()
    entry = {"source": PIN_SOURCE, "quote": PIN_QUOTE}
    assert prose.check_reason("phishscope", "300", entry) == "ok"


def test_a_quote_that_only_main_states_fails():
    """The guard must read the pin. This quote is at origin/main and not at the pin."""
    clone = phishscope()
    pin_text = prose.notes.git(clone, "show", "%s:docs/facts.html" % PIN)
    assert "precision 0.953" not in pin_text
    # Any ref the clone has that moved past the pin will do; a fresh CI clone's origin/main is
    # the newest one, and a working clone may be a commit or two ahead of it.
    moved = [ref for ref in ("origin/main", "HEAD")
             if "precision 0.953" in prose.notes.git(clone, "show", "%s:docs/facts.html" % ref)]
    if not moved:
        pytest.skip("no ref in this clone has moved the quoted line past the pin")
    entry = {"source": PIN_SOURCE, "quote": "precision 0.953"}
    assert prose.check_reason("phishscope", "0.953", entry) == "not-in-source"


def test_a_quote_the_record_never_states_fails():
    phishscope()
    entry = {"source": PIN_SOURCE, "quote": "the gate pack held 12,345 messages"}
    assert prose.check_reason("phishscope", "12345", entry) == "not-in-source"


def test_a_declaration_without_a_quote_fails():
    phishscope()
    assert prose.check_reason("phishscope", "300", {"source": PIN_SOURCE}) == "no-quote"


def test_a_probability_without_a_leading_zero_is_a_claim():
    """The rendered page said "F1 .9521"; a pattern needing a digit before the point missed it."""
    tokens = [token for token, _ in prose.claims("The refit reaches F1 .9521 but flags .0122 of ham.")]
    assert tokens == ["0.9521", "0.0122"]
