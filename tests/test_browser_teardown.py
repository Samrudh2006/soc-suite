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


def _wait_count(marker, count, timeout=10.0):
    """Poll until this many processes carry the marker (the harness and its browser)."""
    deadline = time.time() + timeout
    rows = []
    while time.time() < deadline:
        rows = _marked(marker)
        if len(rows) >= count:
            return rows
        time.sleep(0.2)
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
    """The same property as the Python test, and this one had to be fixed to test anything.

    The first version ran `node -e <script> --socsuite-reaper=<tag>`, and node rejects a
    switch it does not recognise, so the fake browser died at startup and every "is it gone"
    assertion passed for the wrong reason. kapala found it by running the driver by hand and
    looking for survivors. Now the switch comes after a script path - where node passes
    arguments through instead of parsing them - and the driver refuses to call the teardown a
    success unless it first saw the browser alive in a second process group.
    """
    marker = "SOCSUITE_REAP_JS_%d" % os.getpid()
    fake = tmp_path / "fake-browser.mjs"
    fake.write_text(
        "import { spawn } from 'node:child_process';\n"
        "const switchArg = process.argv.find((a) => a.startsWith('--socsuite-reaper='));\n"
        "if (!switchArg) { console.log('NO SWITCH'); process.exit(2); }\n"
        "// A grandchild in its own session: the case a process-group kill cannot reach.\n"
        "spawn(process.execPath, ['-e', 'setTimeout(()=>{},60000)', '--', switchArg],\n"
        "      { detached: true, stdio: 'ignore' }).unref();\n"
        "setTimeout(() => {}, 60000);\n",
        encoding="utf-8")
    driver = tmp_path / "drive.mjs"
    driver.write_text(
        "import { browserProcess, reap } from %r;\n"
        "import { readdirSync, readFileSync } from 'node:fs';\n"
        "const tag = %r;\n"
        "const marked = () => {\n"
        "  const rows = [];\n"
        "  for (const entry of readdirSync('/proc')) {\n"
        "    if (!/^\\d+$/.test(entry)) continue;\n"
        "    try {\n"
        "      const argv = readFileSync(`/proc/${entry}/cmdline`).toString().split('\\0');\n"
        "      if (!argv.includes('--socsuite-reaper=' + tag)) continue;\n"
        "      const stat = readFileSync(`/proc/${entry}/stat`, 'utf8').split(') ')[1].split(' ');\n"
        "      rows.push({ pid: Number(entry), pgid: Number(stat[2]) });\n"
        "    } catch { /* gone between listing and reading */ }\n"
        "  }\n"
        "  return rows;\n"
        "};\n"
        "const waitFor = async (predicate, ms) => {\n"
        "  const until = Date.now() + ms;\n"
        "  while (Date.now() < until) {\n"
        "    if (predicate()) return true;\n"
        "    await new Promise((r) => setTimeout(r, 100));\n"
        "  }\n"
        "  return false;\n"
        "};\n"
        "const twoInTwoGroups = () => {\n"
        "  const rows = marked();\n"
        "  return rows.length >= 2 && new Set(rows.map((row) => row.pgid)).size >= 2;\n"
        "};\n"
        "const chrome = browserProcess(process.execPath, [%r], tag);\n"
        "if (!(await waitFor(twoInTwoGroups, 10000))) {\n"
        "  const rows = marked();\n"
        "  console.log(`PRECHECK FAILED rows=${rows.length} groups=` +\n"
        "              `${new Set(rows.map((row) => row.pgid)).size} exit=${chrome.exitCode}`);\n"
        "  process.exit(1);\n"
        "}\n"
        "reap(tag);\n"
        "const gone = await waitFor(() => marked().length === 0, 5000);\n"
        "console.log(`AFTER ${marked().length}`);\n"
        "process.exit(gone ? 0 : 1);\n"
        % (os.path.join(ROOT, "scripts", "browser_session.mjs"), marker, str(fake)),
        encoding="utf-8")
    run = subprocess.run(["node", str(driver)], capture_output=True, text=True, timeout=90)
    assert "AFTER 0" in run.stdout, run.stdout + run.stderr
    assert run.returncode == 0, run.stdout + run.stderr


@pytest.mark.skipif(not shutil.which("python3"), reason="needs python3 to stand in for a browser")
def test_a_sigkilled_harness_is_only_covered_by_the_gate_sweep(tmp_path):
    """The case kapala measured: SIGKILL to the harness left 14 processes, finally never ran.

    Nothing inside a killed harness can clean up, so the gate has to sweep afterwards. This
    proves the sweep finds a browser whose harness is gone.
    """
    marker = "SOCSUITE_SWEEP_TEST_%d" % os.getpid()
    harness = tmp_path / "harness.py"
    harness.write_text(
        "import subprocess, sys, time\n"
        "tag = sys.argv[1]\n"
        "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)', tag])\n"
        "time.sleep(60)\n", encoding="utf-8")
    proc = subprocess.Popen([sys.executable, str(harness),
                             "--socsuite-reaper=" + marker],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        rows = _wait_count(marker, 2)
        assert len(rows) >= 2, "the harness and its browser did not both start: %r" % (rows,)
        proc.kill()          # SIGKILL: no finally, no signal handler, nothing runs
        proc.wait(timeout=10)
        time.sleep(0.3)
        left = _marked(marker)
        assert left, "the orphan should still be there after the harness was killed"
        assert browser_session.sweep(marker) >= 1
        time.sleep(0.3)
        assert not _marked(marker), "the sweep did not reach the orphaned browser"
    finally:
        browser_session.sweep(marker)
        if proc.poll() is None:
            proc.kill()


@pytest.mark.skipif(not shutil.which("python3"), reason="needs python3 to stand in for a browser")
def test_a_signalled_harness_reaps_in_its_signal_handler(tmp_path):
    """SIGTERM runs code, so the handler can reap; this is the cover between the two."""
    marker = "SOCSUITE_SIGNAL_TEST_%d" % os.getpid()
    harness = tmp_path / "harness.py"
    harness.write_text(
        "import sys, time\n"
        "sys.path.insert(0, %r)\n"
        "from browser_session import browser_process\n"
        "with browser_process(sys.executable, ['-c', 'import time; time.sleep(60)'], tag=%r):\n"
        "    time.sleep(60)\n" % (os.path.join(ROOT, "scripts"), marker), encoding="utf-8")
    # The harness carries the tag as well, so two marked processes is the proof that the
    # browser actually started - without that, "gone afterwards" would pass for nothing.
    proc = subprocess.Popen([sys.executable, str(harness), "--socsuite-reaper=" + marker],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        rows = _wait_count(marker, 2)
        assert len(rows) >= 2, ("the harness and its browser did not both start, so a later "
                               "'gone' assertion would prove nothing: %r" % (rows,))
        proc.terminate()     # SIGTERM: the handler reaps, then re-raises
        proc.wait(timeout=15)
        time.sleep(0.5)
        assert not _marked(marker), "the signal handler did not reap the browser"
    finally:
        browser_session.sweep(marker)
        if proc.poll() is None:
            proc.kill()


def test_a_zombie_is_not_a_live_process():
    """The measurement error that started this: a Z row is dead and cannot be killed."""
    listing = subprocess.run(["ps", "-eo", "stat="], capture_output=True, text=True)
    states = [line.strip() for line in listing.stdout.splitlines() if line.strip()]
    zombies = [state for state in states if state.startswith("Z")]
    live = [state for state in states if state[0] in ("R", "S")]
    assert live, "there is always at least this test process in R or S"
    assert not any(state.startswith("Z") for state in live)
    assert all(state.startswith("Z") for state in zombies)
