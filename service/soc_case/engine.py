from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

MAX_EMAIL = 1024 * 1024
MAX_REPORT = 2 * 1024 * 1024
PHISHSCOPE_REVISION = '25ae9a857d483b6e48a030ad24a5289fbe94f36c'
LOGHAWK_REVISION = '3fd0c11d00c96aa4dc2797988ee5a6820f05fd02'
BEACONHUNTER_REVISION = '3f6cd0b6cba68e63461749ccfc20247682ffc841'
LOG_FORMATS = frozenset({'auto','sshd','syslog','weblog','httpraw','windows','auditd','hdfs'})


@dataclass(frozen=True)
class Scanner:
    label: str
    revision: str
    limit: int
    content_types: frozenset[str]


SCANNERS = {
    'phishscope': Scanner('PhishScope', PHISHSCOPE_REVISION, MAX_EMAIL,
                         frozenset({'message/rfc822','application/octet-stream'})),
    'loghawk': Scanner('LogHawk', LOGHAWK_REVISION, 2 * 1024 * 1024,
                       frozenset({'text/plain','application/octet-stream'})),
    'beaconhunter': Scanner('BeaconHunter', BEACONHUNTER_REVISION, 8 * 1024 * 1024,
                            frozenset({'application/vnd.tcpdump.pcap','application/octet-stream'})),
}


class BadScan(ValueError):
    pass


class BadEmail(BadScan):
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


def run_scan(tool: str, payload: bytes, log_format: str, popular_path: str) -> dict:
    if tool == 'phishscope':
        return run_phishscope(payload)
    scanner = SCANNERS[tool]
    if tool == 'loghawk':
        if b'\x00' in payload or not payload.strip():
            raise BadScan('Choose a supported text log or an XML export, not a binary log.')
        if log_format not in LOG_FORMATS:
            raise BadScan('Choose a supported LogHawk format.')
        input_name = 'upload.log'
    else:
        magic = payload[:4]
        if magic not in {b'\xd4\xc3\xb2\xa1', b'\xa1\xb2\xc3\xd4', b'\x4d\x3c\xb2\xa1',
                         b'\xa1\xb2\x3c\x4d', b'\x0a\x0d\x0d\x0a'}:
            raise BadScan('Choose an uncompressed .pcap or .pcapng capture.')
        input_name = 'upload.pcapng' if magic == b'\x0a\x0d\x0d\x0a' else 'upload.pcap'
        if not Path(popular_path).is_file():
            raise RuntimeError('BeaconHunter offline intel file is unavailable')

    worker_path = Path(__file__).with_name('worker.py').resolve()
    # The parent owns the directory, so a timeout/kill of the parser still erases
    # the upload. Linux shared memory avoids writing the input to persistent storage.
    with tempfile.TemporaryDirectory(dir='/dev/shm') as scratch:
        (Path(scratch) / input_name).write_bytes(payload)
        with tempfile.TemporaryFile(dir=scratch) as output, tempfile.TemporaryFile(dir=scratch) as errors:
            try:
                finished = subprocess.run(
                    [sys.executable, str(worker_path), tool, input_name, log_format, popular_path],
                    cwd=scratch, stdout=output, stderr=errors, timeout=18,
                    env={'PATH': os.defpath, 'LANG': 'C.UTF-8', 'PYTHONIOENCODING': 'utf-8'},
                )
            except subprocess.SubprocessError as exc:
                raise BadScan(f'{scanner.label} did not finish within the service limits.') from exc
            if finished.returncode == 3:
                raise BadScan(f'{scanner.label} could not parse any supported records. No case was saved.')
            if finished.returncode:
                raise BadScan(f'{scanner.label} could not analyze this upload within the service limits.')
            output.seek(0)
            report = output.read(MAX_REPORT + 1)
    try:
        if len(report) > MAX_REPORT:
            raise ValueError
        result = json.loads(report)
        if not isinstance(result, dict):
            raise ValueError
        return result
    except ValueError as exc:
        raise BadScan(f'{scanner.label} did not produce a valid report within the service limits.') from exc
