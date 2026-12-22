from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile

MAX_EMAIL = 1024 * 1024
MAX_REPORT = 2 * 1024 * 1024
PHISHSCOPE_REVISION = 'f6f5576372ec66e633d2a0068025c5b01366e36a'


class BadEmail(ValueError):
    pass


def run_phishscope(payload: bytes) -> dict:
    # Require a mail header block; the CLI intentionally accepts arbitrary input.
    header = re.split(rb'\r?\n\r?\n', payload, maxsplit=1)
    if len(header) != 2 or not re.search(rb'(?im)^(from|subject|message-id):', header[0]):
        raise BadEmail('Choose an RFC 5322 .eml file with email headers.')
    try:
        with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
            subprocess.run(
                [sys.executable, '-m', 'soc_case.worker'], input=payload,
                stdout=output, stderr=errors, timeout=8,
                env={'PATH': os.defpath, 'LANG': 'C.UTF-8', 'PYTHONIOENCODING': 'utf-8'},
                check=True,
            )
            output.seek(0)
            report = output.read(MAX_REPORT + 1)
        if len(report) > MAX_REPORT:
            raise ValueError('report too large')
        result = json.loads(report)
        if not isinstance(result, dict) or result.get('tool', {}).get('name') != 'phishscope':
            raise ValueError('unexpected report')
        return result
    except (subprocess.SubprocessError, ValueError) as exc:
        raise BadEmail('PhishScope could not analyze this email within the service limits.') from exc
