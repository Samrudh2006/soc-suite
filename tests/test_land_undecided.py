"""Three outcomes at the landing gate: a fault blocks, an unasked question permits, garbage refuses.

Measured 2027-01-02: vajra's full gate finished in 168 s and exited 1 on one line - check_font_coverage
"unverified: No module named brotli". Installing brotli turned that guard green, so it had never been red;
it could not look. The landing gate read both verbs the same way, so a box without an optional dependency
could not land anything, and the only way through was a standing waiver in land_skip.json.

The rule these cases hold: a guard that looked and found the fault blocks the landing; a guard that could
not look is named and permitted, and the run that permitted it is never called green; a line this gate
cannot read a guard's name from is refused, because an unreadable refusal is not a pass.
"""
from __future__ import annotations

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import land  # noqa: E402


class TheThreeOutcomes(unittest.TestCase):
    def test_a_failing_guard_blocks(self):
        blocking, undecided, deferred, unreadable = land.verdict(
            "FAIL scripts/check_x.py  one thing wrong\n", {})
        self.assertEqual(blocking, ["scripts/check_x.py"])
        self.assertEqual(undecided, [])

    def test_a_guard_that_could_not_look_is_permitted_and_named(self):
        blocking, undecided, deferred, unreadable = land.verdict(
            "cannot decide scripts/check_font_coverage.py  unverified: No module named brotli\n", {})
        self.assertEqual(blocking, [], "a missing instrument blocked the landing")
        self.assertEqual(undecided, ["scripts/check_font_coverage.py"],
                         "the guard that could not look was not named, so the report cannot say what "
                         "this run did not prove")

    def test_a_declared_guard_is_still_deferred(self):
        blocking, undecided, deferred, unreadable = land.verdict(
            "FAIL scripts/check_staged.py  dirty tree\n",
            {land.norm("scripts/check_staged.py"): "runs before staging"})
        self.assertEqual(blocking, [])
        self.assertEqual(deferred, ["scripts/check_staged.py"])

    def test_a_line_naming_no_guard_is_refused(self):
        blocking, undecided, deferred, unreadable = land.verdict("FAIL \n", {})
        self.assertEqual(blocking, [])
        self.assertEqual(len(unreadable), 1, "an unreadable line was not refused")

    def test_a_name_that_is_not_a_guard_is_still_a_blocking_name(self):
        # guard_of reads whatever follows the verb; a name that is not a guard in the tree is caught
        # by the caller's stale-waiver check, not here. Recorded so nobody later reads this as a pass.
        blocking, undecided, deferred, unreadable = land.verdict("FAIL the test suite\n", {})
        self.assertEqual(blocking, ["the test suite"])

    def test_both_outcomes_in_one_run_keep_their_own_lists(self):
        blocking, undecided, deferred, unreadable = land.verdict(
            "FAIL scripts/check_a.py  broken\n"
            "cannot decide scripts/check_b.py  no browser\n", {})
        self.assertEqual(blocking, ["scripts/check_a.py"])
        self.assertEqual(undecided, ["scripts/check_b.py"])


if __name__ == "__main__":
    unittest.main()
