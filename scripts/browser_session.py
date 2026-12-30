#!/usr/bin/env python3
"""Every browser this suite opens carries a marker, and every close reaps what is left.

`browser.close()` ends the session; it does not guarantee the process tree is gone, and
a run killed at its timeout leaves the tree behind. Those orphans are invisible in the
repository that made them - the failure lands on whichever lane runs next, as a check
that hangs and looks broken.

So a unique switch on the browser's command line identifies our browser, and the close
kills anything still carrying it. Identification is by the marker rather than by name or
parent pid, because reparenting is exactly what defeats a parent-pid kill: a browser
whose parent died is now a child of PID 1 and no longer in anyone's process group.

    from browser_session import browser_process, marker, tagged

    tag = marker()
    with browser_process(CHROME, ["--headless=new"], tag=tag) as proc:
        ...                       # talk to it; the tree is reaped even if this raises

Measured 2026-12-30: seventeen clones, five of them starting a browser inside a check,
eleven files, and not one reaping. The box then showed 787 chrome rows and 15 defunct
pythons - but those rows are zombies, already dead and waiting on an init that does not
reap in this container, and no kill can remove them. A count of ps rows is not a leak
measurement; the question is whether any matching process is in state R or S.
"""

from __future__ import annotations

import contextlib
import os
import signal
import shutil
import subprocess
import sys
import tempfile
import time


def marker() -> str:
    """A tag unique to this run, so a reap can never touch another lane's browser."""
    return "socsuite-reap-%d-%d" % (os.getpid(), int(time.time() * 1000))


def profile_dir(tag: str) -> str:
    """A profile directory carrying the tag, for the sweep that runs after a killed harness.

    Chrome's children do not repeat their parent's whole command line, but the profile
    directory is on the browser's own command line and its children are found by it. kapala
    measured why this matters: a group kill after the browser exits leaves nothing live, but
    a SIGKILL to the harness itself left fourteen processes running, and only a sweep that
    runs after the harness is gone can find them.
    """
    return os.path.join(tempfile.gettempdir(), "socsuite-browser-" + tag)


def tagged(args, tag: str) -> list:
    """The browser's own arguments plus the switches that identify this run."""
    return list(args) + ["--user-data-dir=" + profile_dir(tag), "--socsuite-reaper=" + tag]


def sweep(tag: str) -> int:
    """Post-run pass for a gate: reap anything still carrying the tag, harness or no harness.

    This is the only one of the three that covers a harness killed with SIGKILL, because
    that harness runs no code at all - not its finally, not its signal handler.
    """
    return reap(tag)


def _ancestors() -> set:
    """This process and everything above it, so a reap can never take the caller down."""
    seen, pid = set(), os.getpid()
    while pid and pid not in seen:
        seen.add(pid)
        try:
            with open("/proc/%d/stat" % pid, encoding="utf-8") as handle:
                fields = handle.read().rsplit(")", 1)[1].split()
            pid = int(fields[1])
        except (OSError, IndexError, ValueError):
            break
    return seen


def _matching(tag: str) -> list:
    """Pids carrying the tag as their own argument - an exact match, never a substring.

    pgrep -f matches the tag anywhere in a command line, so a shell or a test runner that
    merely mentions the tag is a match, and a reap started from such a shell kills it. That
    happened while writing this: the shell running the test carried the tag in its heredoc
    and was killed by the reap it had just started. Comparing whole arguments in
    /proc/<pid>/cmdline cannot make that mistake.
    """
    switch = ("--socsuite-reaper=" + tag).encode()
    protected = _ancestors()
    found = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        pid = int(entry)
        if pid in protected:
            continue
        try:
            with open("/proc/%d/cmdline" % pid, "rb") as handle:
                argv = handle.read().split(b"\0")
        except OSError:
            continue
        if switch in argv:
            found.append(pid)
    return found


def reap(tag: str) -> int:
    """Kill anything still carrying this run's marker, children first. Returns how many."""
    pids = _matching(tag)
    for pid in pids:
        try:
            subprocess.run(["pkill", "-KILL", "-P", str(pid)], capture_output=True)
        except OSError:
            pass
        try:
            os.kill(pid, 9)
        except ProcessLookupError:
            pass
        except PermissionError:
            pass
    # The profile directory is how the sweep finds the tree, and leaving it behind is how this
    # box reached 261 /tmp/cdp-console-* directories and 34 MB free: a run that reaps its
    # processes still contributes to the next run's failure. Remove it after the kill.
    profile = profile_dir(tag)
    removed = False
    if os.path.isdir(profile):
        shutil.rmtree(profile, ignore_errors=True)
        removed = True
    if pids or removed:
        print("browser_session: reaped %d browser process(es) left by %s%s"
              % (len(pids), tag, "; removed its profile directory" if removed else ""),
              file=sys.stderr)
    return len(pids)


@contextlib.contextmanager
def browser_process(command, args=(), tag: str | None = None, **kwargs):
    """Start a tagged browser and reap everything still carrying the tag, however it ends.

    Three covers, because there are three ways a session ends: the block finishes or raises
    (the finally), the harness is signalled (the handlers below), or the harness is killed
    with SIGKILL and runs nothing at all (only `sweep(tag)` from the gate reaches that one).
    """
    tag = tag or marker()
    proc = subprocess.Popen([command] + tagged(args, tag), **kwargs)
    previous = {}

    def _on_signal(signum, _frame):
        reap(tag)
        signal.signal(signum, previous.get(signum, signal.SIG_DFL))
        os.kill(os.getpid(), signum)

    for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        try:
            previous[signum] = signal.signal(signum, _on_signal)
        except (ValueError, OSError):
            pass
    try:
        yield proc
    finally:
        for signum, handler in previous.items():
            try:
                signal.signal(signum, handler)
            except (ValueError, OSError):
                pass
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
        reap(tag)
