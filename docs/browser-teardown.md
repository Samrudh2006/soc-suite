# A browser a check starts must be a browser the check kills

**The number in `ps` is not a measurement.** On 2026-12-30 this box showed 787 chrome
rows and 15 defunct pythons, and two lanes went looking for a leak. The rows were
zombies: already dead, reparented to PID 1, waiting on an init that does not reap in this
container. `kill -9` does nothing to a zombie, `pkill -P` finds nothing because the
parent is PID 1, and a group kill cannot reach a process that has already exited. The
only question worth asking is `ps -o stat= -p <pid>`: **Z** is dead and waiting, **R** or
**S** is live. `ps` also truncates argument lists to the screen width, so anything that
matches on a `ps` grep can miss the process it is looking for. Read `/proc/<pid>/cmdline`
when the answer matters.

**The root cause is memory.** This box has 1.99 GB of RAM. At the moment two of its lanes
failed, it held 125 live chrome processes, 458 zombies and 261 `/tmp/cdp-console-*`
directories, with 34 MB available. Killing the live chrome freed 1447 MB, and the gate
then ran green in 110 seconds. Concurrency and the leak are both true observations that
point at that: two gates at once, or one gate that leaves browsers behind, and the box runs
out. Every browser-driven check in every lane on this box inherits the constraint.

**Telling a starved box from a broken guard takes one attempt.** A broken guard fails the
same way every time. A starved box fails wherever it happens to be: dangle saw
`check_grid_display` fail, then `check_console_offline`, on the same tree. If the failing
check differs between attempts, look at the box before the code.

**Before a gate run, not after it fails:** check available memory and the live chrome count.
`/workspace/gate_preflight.sh` prints both and refuses under a threshold, and
`ps -o stat=` is the only honest way to count browsers, because a `Z` row is a corpse.

**Leftover profile directories are their own contribution.** This box carried 12
`/tmp/cdp-console-*` directories, 351 MB of them, written at 22:36 and 23:37 - before the
changes below - and no repository in this suite creates that name, so they are orphans from
ad-hoc browser runs rather than from a gate. They were removed and the box went from 12
directories to 0. Any lane whose driver sets its own `--user-data-dir` must remove it when it
reaps: a profile directory is a few hundred megabytes of a two-gigabyte box, and the next
lane pays for it.

That said, the teardown below is still owed, for the case the same measurement found:
a close that throws, or a run killed between launch and close, leaves a live tree behind
that lands on whichever lane runs next. So is the profile directory: 261 `/tmp/cdp-console-*`
directories were part of how the box reached 34 MB free, which is why the references here
remove theirs when they reap.

## What actually leaks: the harness dying, not a careless close

kapala measured the paths separately, and the result changes the fix:

| what was done | processes left after 2 s |
| --- | --- |
| SIGTERM to the direct child | 0 |
| SIGKILL to the direct child | 0 |
| **SIGKILL to the harness itself** | **14** |

Chrome's children exit when the main process dies cleanly. So the leak is not "teardown
runs and is not thorough" - a reader told that will make the case that already works more
thorough and miss the case that does not. **The leak is the harness dying without running
teardown at all**, which is exactly what a gate timeout or a SIGKILL creates.

Three covers, and the third is the one that is usually left out:

1. A `try/finally` around the session body - covers a normal exit and an exception.
2. Signal handlers for `SIGINT`, `SIGTERM` and `SIGHUP` - covers a harness that is asked
   to stop, because that harness still runs code.
3. **A post-run sweep in the gate** that finds browser groups by the profile directory on
   their command line and kills them - the only cover for a SIGKILL, where the harness runs
   nothing at all: no finally, no handler.

Both references here implement all three (`browser_process` / `browserProcess`, plus
`sweep(tag)` for the gate), and `tests/test_browser_teardown.py` proves each one: a block
that raises, a harness sent SIGTERM, and a harness killed with SIGKILL whose browser is
reaped only by the sweep.

One more number for anyone auditing this later: **one Chrome launch is 14 processes on this
machine**, and after a group kill the dead ones stay as zombies because PID 1 does not reap
in this container. So a future count of "N chrome processes" is counting corpses as well as
live browsers. The number that means something is the count in state R or S.

## Gate discipline: an answer that cannot be wrong

Two ways a check is wrong before it runs, both measured on this box tonight.

**A starved box.** The failing check moves between attempts, because whichever one reaches a
browser first is the one that runs out of memory. A broken guard fails the same way every
time. Check the box before the run (`gate_preflight.sh`), not after it fails.

**An exit code read through a pipe.** `tool ... | head -12` and then `$?` reads *head's*
status, so the command reports 0 whatever it did. ioctrace probed a CLI that way, got 0 from
a command that exits 3, and only caught it by re-running bare. When the exit code is the
answer: do not pipe; if you must, `set -o pipefail` or read `${PIPESTATUS[0]}`. The tell is
worth remembering too - **a probe that has never returned non-zero is more likely broken than
passing**, and the same is true of a guard whose failure path nobody has ever seen.

Both are the same fault as the zombie count and the vacuous node test: the check's answer was
fixed before it ran.

Every check in this doc was measured against a local `http.server`. `docs/served-page-checks.md`
carries the four properties that make the same check run against the page a reader is actually
served - the base URL as a parameter, the page's own links resolving against its origin, the
download read from the Blob rather than from disk, and the comparison targets kept local.

The commit path has its own version of this - a stale index entry that ships a message the
diff does not show - and `docs/commit-integrity.md` carries it, because it is the fault that
happens most often and is the least visible.

## What the seventeen clones do

Eleven files in five repositories start a browser from inside a check. Before 2026-12-30
none of them reaped anything, and no file in any clone mentioned `killpg`,
`start_new_session`, `detached: true` or a negative-pid kill.

| repository | files that start a browser | runs on a gate |
| --- | --- | --- |
| kapala | `tests/console_boot.mjs`, `tests/console_mobile.mjs`, `tests/console_run_arrival.mjs` | yes, `scripts/check.py` runs all three |
| anveshana | `tests/browser.mjs`, `tests/stale-markup.mjs`, `scripts/check_overflow.mjs` | yes, `browser.yml` runs the two tests |
| dastavej | `scripts/check_big_case.mjs`, `scripts/check_seal_path.mjs`, `scripts/check_tab_report.mjs` | yes |
| dangle | `bench/console_inputs.py`, imported by `scripts/check_grid_display.py` | yes, through the import |
| vajra | `scripts/verify_live_console.py` | yes |

anveshana fixed its three on 19dc4dc: each launches through `tagged()` and closes through
`closeAndReap()` in `scripts/reaper.mjs`, and all four CI jobs are green with the tests
exercising the path rather than `node --check` accepting it.

## The reference: identify your own children by what they carry

The design that survives reparenting is anveshana's, and it is what this repository now
carries in `scripts/browser_session.py` and `scripts/browser_session.mjs`:

1. Put a unique switch on the browser's own command line -
   `--socsuite-reaper=<tag>`, where the tag is built from the pid and the clock.
2. On the way out, in a `finally`, kill everything whose command line still carries that
   switch, children first, and log how many.
3. Match the **whole argument**, not a substring of the command line. `pgrep -f` matches
   the tag anywhere, so a shell or a test runner that merely mentions the tag is a match:
   writing this killed the shell that was running the test, because its own heredoc
   contained the tag. Reading `/proc/<pid>/cmdline` and comparing arguments cannot make
   that mistake. The reference also excludes its own ancestors.

A process-group kill (`start_new_session=True` plus `os.killpg`) is still accepted by the
check below, because it handles the live tree correctly when the harness is alive to run it.
It is not enough on its own: a child that calls `setsid` or is reparented is in nobody's
group, and a harness killed with SIGKILL never runs the kill at all. The tests in `tests/test_browser_teardown.py` build exactly that
process - a grandchild that leaves the group - and prove the tag-based reap takes it
while a group kill could not.

## The check

    python3 scripts/check_browser_teardown.py                  # this repository
    python3 scripts/check_browser_teardown.py --repos-dir ..   # every clone beside it

It answers two questions per file and prints both halves of the answer: does the file
start a browser, and does it reap what it starts. A launcher that does neither is a LEAK
and fails. The pass line counts what it saw:

    soc-suite      0 file(s) start a browser, 0 of them reap what they start; 75 file(s) scanned, 75 start no browser

"No browser here" and "browser with a teardown" are different answers, and a pass line
that does not say which is which is how the second became the first across five
repositories.

## What a cross-repo finding owes the lane that owns the code

This audit got dangle wrong twice. It first reported dangle as a victim whose guard opens
no browser - it had found `scripts/check_console_inputs.py`, which reads a recorded JSON.
The browser is two files away: `scripts/check_grid_display.py` imports `Browser` and
`free_port` from `bench/console_inputs.py`, which is where the `Popen` and the `terminate`
live. dangle's lane had it right, and corrected it.

So: **a cross-repo finding names the file and the line it came from, and says what that
file does - not what the repository does.** The owning lane can check a file and a line in
seconds; it cannot check a sentence about its behaviour without redoing the audit, and by
then the sentence is in a document other lanes read as fact.
