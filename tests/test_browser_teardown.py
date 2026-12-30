"""The teardown check must tell three states apart, and the reference must really reap.

A guard that only ever says "no browser here" has never been asked the question. Each
test below feeds it a file that leaks, a file that reaps, and a file with no browser, and
then proves the reference launcher kills what a group kill would miss: a grandchild that
calls setsid and leaves the group, the shape that lands on the next lane as a hung check.
"""

import os
import shutil
import subprocess
import sys
import time

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from scripts import browser_session, check_browser_teardown  # noqa: E402

LEAKER = """import subprocess
proc = subprocess.Popen([CHROME, "--headless=new"])
try:
    run()
finally:
    proc.terminate()
"""

TAGGED_REAPER = """import subprocess, os
tag = "x-" + str(os.getpid())
proc = subprocess.Popen([CHROME, "--headless=new", "--reaper=" + tag])
try:
    run()
finally:
    subprocess.run(["pkill", "-KILL", "-f", tag])
"""

GROUP_REAPER = """import subprocess, os, signal
proc = subprocess.Popen([CHROME, "--headless=new"], start_new_session=True)
try:
    run()
finally:
    os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
"""

PLAIN = """print("no browser in this file")
"""


def test_a_launcher_that_only_kills_its_child_is_a_leak():
    assert check_browser_teardown.classify(LEAKER)["state"] == "leak"


def test_a_launcher_that_tags_its_browser_and_kills_the_tag_is_reaped():
    assert check_browser_teardown.classify(TAGGED_REAPER)["state"] == "reaped"


def test_a_launcher_that_kills_its_group_is_reaped():
    assert check_browser_teardown.classify(GROUP_REAPER)["state"] == "reaped"


def test_a_file_with_no_browser_is_not_a_pass_about_reaping():
    assert check_browser_teardown.classify(PLAIN)["state"] == "no-browser"


def test_the_guard_fails_on_a_leaker_and_passes_once_it_reaps(tmp_path):
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    (scripts / "drive.py").write_text(LEAKER, encoding="utf-8")
    failing = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "check_browser_teardown.py"),
                              "--root", str(tmp_path)], capture_output=True, text=True)
    assert failing.returncode == 1
    assert "drive.py" in failing.stderr
    assert "start no browser" in failing.stdout

    (scripts / "drive.py").write_text(TAGGED_REAPER, encoding="utf-8")
    passing = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "check_browser_teardown.py"),
                              "--root", str(tmp_path)], capture_output=True, text=True)
    assert passing.returncode == 0
    assert "1 file(s) start a browser, 1 of them reap" in passing.stdout


def _marked(marker):
    """Processes whose own arguments carry the marker, read from /proc.

    ps truncates args to the screen width, so a marker at the end of a long command line
    is invisible to a ps grep - which is how a count of ps rows came to be trusted as a
    leak measurement. /proc/<pid>/cmdline is the whole argument list.
    """
    rows = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            with open("/proc/%s/cmdline" % entry, "rb") as handle:
                argv = handle.read().split(b"\0")
            with open("/proc/%s/stat" % entry, encoding="utf-8") as handle:
                pgid = handle.read().rsplit(")", 1)[1].split()[2]
        except (OSError, IndexError):
            continue
        if any(marker.encode() in arg for arg in argv):
            rows.append("%s %s" % (entry, pgid))
    return rows


def _wait_marked(marker, groups=1, timeout=10.0):
    """Poll until the fake browser has started (and left its group), or give up."""
    deadline = time.time() + timeout
    live = []
    while time.time() < deadline:
        live = _marked(marker)
        if len({line.split()[1] for line in live}) >= groups:
            return live
        time.sleep(0.2)
    return live


@pytest.mark.skipif(not shutil.which("python3"), reason="needs python3 to stand in for a browser")
def test_the_reference_reaps_a_grandchild_that_left_the_process_group(tmp_path):
    """A group kill cannot reach this one: it calls setsid and is reparented. The tag can."""
    marker = "SOCSUITE_REAP_TEST_%d" % os.getpid()
    # The inner script takes the tag from its own command line and hands it to a grandchild
    # that leaves the process group, so only a marker-based reap can find it.
    inner = (
        "import os, subprocess, sys, time\n"
        "tag = sys.argv[-1]\n"
        "child = subprocess.Popen([sys.executable, '-c', "
        "'import os,sys,time; os.setsid(); time.sleep(60)', tag])\n"
        "time.sleep(60)\n"
    )
    argv = [sys.executable, "-c", inner]
    with browser_session.browser_process(argv[0], argv[1:], tag=marker,
                                         stdout=subprocess.DEVNULL,
                                         stderr=subprocess.DEVNULL) as proc:
        live = _wait_marked(marker, groups=2)
        assert live, "the fake browser did not start"
        groups = {line.split()[1] for line in live}
        assert len(groups) > 1, "the grandchild was meant to leave the process group"
        assert proc.poll() is None
    time.sleep(0.5)
    assert not _marked(marker), "a process carrying the tag survived the teardown"


@pytest.mark.skipif(not shutil.which("node"), reason="needs node for the .mjs reference")
def test_the_node_reference_reaps_a_grandchild_that_left_the_process_group(tmp_path):
    marker = "SOCSUITE_REAP_JS_%d" % os.getpid()
    driver = tmp_path / "drive.mjs"
    driver.write_text(
        "import { spawn } from 'node:child_process';\n"
        "import { browserProcess, reap } from %r;\n"
        "const tag = %r;\n"
        "const inner = \"const {spawn}=require('child_process');\" +\n"
        "  \"spawn(process.execPath,['-e','require(\\\"child_process\\\").execSync(\\\"ps\\\");\" +\n"
        "  \"setTimeout(()=>{},60000)',process.argv[1]],{detached:true,stdio:'ignore'}).unref();\" +\n"
        "  \"setTimeout(()=>{},60000);\";\n"
        "const chrome = browserProcess(process.execPath, ['-e', inner], tag);\n"
        "setTimeout(() => { reap(tag); }, 900);\n"
        % (os.path.join(ROOT, "scripts", "browser_session.mjs"), marker),
        encoding="utf-8")
    run = subprocess.run(["node", str(driver)], capture_output=True, text=True, timeout=60)
    assert run.returncode == 0, run.stderr
    time.sleep(0.5)
    assert not _marked(marker), "a process carrying the tag survived the node teardown"


def test_a_zombie_is_not_a_live_process():
    """The measurement error that started this: a Z row is dead and cannot be killed."""
    listing = subprocess.run(["ps", "-eo", "stat=,pid="], capture_output=True, text=True)
    zombies = [line.split() for line in listing.stdout.splitlines() if line.split()[0].startswith("Z")]
    live = [line.split() for line in listing.stdout.splitlines()
            if line.split()[0][:1] in ("R", "S")]
    assert all(row[0].startswith("Z") for row in zombies)
    assert live, "there is always at least this test process in R or S"
    assert not any(row[0].startswith("Z") for row in live)
