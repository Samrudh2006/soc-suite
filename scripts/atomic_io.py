#!/usr/bin/env python3
"""Write a tracked file so that a killed run cannot leave it empty or half-written.

Copied from beaconhunter's scripts/atomic_io.py on 2026-12-30, where it was measured rather
than assumed: that lane's docs/index.html came back as 0 bytes after a run was killed between
the truncate and the fill, and five of five interrupted rounds left a prefix of the new text
with a plain open(path, "w") while five of five came out intact through this module.

`soc-suite` had the same class in nine writers - the hub page, the docs page, the coverage
page, index.html's JSON-LD, the console manifest, the hold record, the pin records and the
prose files. The dangerous state is not the empty file: it is the 60%-written page that still
draws its header and has lost its console script, which is plausible-but-wrong rather than
obviously broken, and it ships.

What this does not promise: durability against a power cut on a filesystem that ignores
fsync. It promises the target is never observed as a partial write.
"""

from __future__ import annotations

import os
import tempfile


def write_text(path: str, text: str, encoding: str = "utf-8") -> None:
    """Replace `path` with `text`, atomically, keeping the file's mode."""
    path = os.path.abspath(str(path))
    directory = os.path.dirname(path) or "."
    try:
        mode = os.stat(path).st_mode & 0o777
    except FileNotFoundError:
        mode = 0o644
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".atomic-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding=encoding, newline="") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
