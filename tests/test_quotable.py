"""A run that says it is not quotable must not become a published number.

The field lives in the tool's own results file, so the check is only as good as its reading of
it: absent means nothing to hold, false means the figure is not publishable, true means it is.
"""

import contextlib
import io
import os
import sys
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import check_quotable  # noqa: E402


def run_with(body):
    out = io.StringIO()
    with mock.patch.object(check_quotable, "file_at", lambda *a: body):
        with contextlib.redirect_stdout(out):
            code = check_quotable.main()
    return code, out.getvalue()


def test_an_unquotable_source_fails_the_hub():
    code, out = run_with('{"quotable": false, "suites": []}')
    assert code == 1, out
    assert "UNQUOTABLE" in out


def test_a_quotable_source_passes():
    code, out = run_with('{"quotable": true}')
    assert code == 0, out


def test_a_source_without_the_field_is_not_a_failure():
    code, out = run_with('{"suites": []}')
    assert code == 0, out
    assert "nothing to hold" in out
