"""A number is checked against the quantity its row is about, not against any number in the file.

On 2027-01-02 the README's throughput row was changed to 999,999 lines per second as a probe and
landed, because docs/SCALE.md states a peak memory of "1" MB and 1 MB is 1,000,000 bytes - within
0.1% of 999,999. The conversion was reported as a NOTE, and a note does not fail. These cases plant
that exact fault: a size unit somewhere else in the row must not license a number that is not the
size.
"""
from __future__ import annotations

import importlib.util
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPEC = importlib.util.spec_from_file_location(
    "row_numbers", os.path.join(ROOT, "scripts", "check_readme_row_numbers.py"))
row_numbers = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(row_numbers)

THROUGHPUT_ROW = ("1,000,000 log lines through parsing, rules, scoring and correlation "
                  "**999,999 lines per second and 16,794 events per second** "
                  "(0.0731 events per line), 57.2 MB peak")


def test_a_size_elsewhere_in_the_row_does_not_license_a_throughput_number() -> None:
    # The source's "1" MB is 1,000,000 bytes; 999,999 is within the old tolerance of it.
    assert row_numbers.scaled("999999", {"1000000"}, THROUGHPUT_ROW) is None


def test_the_number_that_carries_its_own_unit_still_converts() -> None:
    assert row_numbers.scaled("57.2", {"57200000"}, THROUGHPUT_ROW) is not None

