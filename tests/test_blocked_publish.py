"""A blocked publish has to explain itself on the run summary.

The gate is only half the fix. The other half is that a frozen publish says
which check stopped it, what that check printed, and what the reader is getting
instead - otherwise the next person sees a red workflow and starts debugging
the wrong thing. These tests feed summarise() the shapes the GitHub API returns
and check the markdown it produces.
"""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from scripts import report_blocked_publish as rbp  # noqa: E402


def test_failed_steps_are_read_out_of_the_jobs_payload():
    jobs = {"jobs": [
        {"id": 1, "name": "check / figures", "steps": [
            {"name": "Figures agree with the tool repositories", "conclusion": "success"},
            {"name": "No pin has fallen further behind than its budget", "conclusion": "failure"},
        ]},
        {"id": 2, "name": "check / guards", "steps": [
            {"name": "identity and citation guards", "conclusion": "skipped"},
        ]},
    ]}
    assert rbp.failed_steps(jobs) == [
        ("check / figures", "No pin has fallen further behind than its budget", 1)]


def test_the_summary_names_the_check_its_output_and_the_live_deploy():
    text = rbp.summarise(
        "abcdef1234567",
        [("check / figures", "The published pages carry these figures", 1)],
        {1: ["loghawk: index.html says 148,297 ev/s, figures.json says 151,204", "FAILED"]},
        "the reader is still getting `1234567` from 2026-12-28T17:38:00Z (deployment state: success)")
    assert "Publish blocked" in text
    assert "`abcdef1`" in text
    assert "The published pages carry these figures" in text
    assert "148,297 ev/s" in text
    assert "still getting `1234567`" in text


def test_a_failure_with_no_named_step_still_says_something():
    text = rbp.summarise("abcdef1", [], {}, "no deployment on record")
    assert "failed without naming a step" in text
    assert "no deployment on record" in text


def test_a_plain_text_job_log_is_read_as_well_as_a_zip():
    # GitHub answers this endpoint with a zip for a whole run and with plain text
    # for one job. The first version of this only understood the zip, so the
    # summary named the check and threw away what it printed.
    log = (
        "2026-12-28T18:06:24.7552920Z ##[group]Run python3 scripts/check_page.py\n"
        "2026-12-28T18:06:24.7552920Z FAIL the page states '61,066' and figures.json "
        "does not produce it\n"
        "2026-12-28T18:06:24.7552920Z 2 of 162 checks failed\n"
        "2026-12-28T18:06:24.7552920Z ##[error]Process completed with exit code 1.\n"
    ).encode("utf-8")
    lines = rbp.failing_lines(log)
    assert "FAIL the page states '61,066' and figures.json does not produce it" in lines
    assert all(not line.startswith("2026-12-28T") for line in lines)
