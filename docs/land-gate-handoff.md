# Adopting the landing gate

Four files, one command, four steps. The gate is in front of the push path every lane already uses; it does not change how a lane lands, and it holds no credential.

| file | what it is |
| --- | --- |
| `scripts/land.py` | the gate: reads the guards' names, runs them in a chosen environment, refuses, then pushes |
| `scripts/land.json` | the lane's settings: gate command, skip file, push command, push environment, browser guards, hidden binaries |
| `scripts/land_skip.json` | the deferrals, by exact guard name, each with the reason it cannot pass before a commit or a deploy |
| `scripts/land_selftest.py` | the proof, in four steps |

## The four steps

1. `python3 scripts/land.py --dry-run "probe" README.md` - it prints which environment it ran in and then either passes or names the guards that failed.
2. Plant a failing test, run the same command, require exit 1 and `REFUSED: 1 guard(s) failed: the test suite` - the name, not a word from the middle of the sentence.
3. Plant a guard that prints `cannot decide - ...` and exits 3, run the same command, require exit 1 and a refusal that names that guard. **Cannot-decide is a refusal at a landing gate.** A guard that could not run has not passed, and a lane that wants to land anyway declares it by name in `scripts/land_skip.json` with a reason.
4. `python3 scripts/land_selftest.py --full` - it plants both faults and the browser one itself, removes them in a finally, and exits 0 only when every fault was caught.

A lane that runs steps 1 to 3 has proved that a failing test refuses and that the browser half is exercised. Step 4 is the one that proves the property most lanes need most: a guard the lane cannot run locally must stop the landing unless it is declared.

## A line a lane can verify about itself: every generator's --check form is in the gate

Generated files are where a stale claim survives: a page, a stamp, a count, a report. The gate should run each generator's `--check` form - writes nothing, exits non-zero when the committed file is not what the generator would write - so a stale generated file cannot land. soc-suite's gate runs five of them (`build_proofs.py`, `build_docs.py`, `build_coverage.py`, `build_reports.py`, `build_readme_assets.py`) plus a byte-identical rebuild of the hub.

To verify it about yourself, list the scripts that offer a `--write` and check that each one has a `--check` and that the gate names it:

    grep -ln '\-\-write' scripts/*.py

Every name that comes back should appear in the gate's step list in its `--check` form, or the lane is one forgotten command away from shipping a file its generator would not produce. On 2027-01-01 that happened four times across three lanes in a few hours - three PhishScope stamp assertions and one ioctrace test count - and in each case the guard was right and the generated file was stale.

And when such a guard fails, run the generator. Rewriting the assertion is the one response that guarantees the failure returns.

## A selftest that plants a fault must be able to restore it without finishing

If the gate's selftest plants a fault in the tree, the restore path is part of the selftest. A `finally` covers an exception and not a signal; on 2027-01-01 a 110-second command cap killed loghawk's cannot-decide case mid-run and left its planted stub in a guard, and only a person reading the diff caught it.

Three things to check about your own selftest, in this order: it records the original bytes before it writes; it handles SIGTERM and SIGINT by restoring and exiting non-zero; and it refuses at startup (exit 3, naming the file and the `git checkout --` that clears it) when it finds a planted file a previous run left behind. The planted text must carry a marker of its own - a diff against HEAD proves nothing in a tree that may have uncommitted work.

soc-suite's `scripts/land_selftest.py` is the reference: `plant()`, `restore_all()`, `_on_signal`, and `leftover()`, with `tests/test_land_selftest_restore.py` proving each property.

## The skip file is the mechanism, not a formality

`scripts/land_skip.json` holds guards that genuinely cannot pass before a commit or a deploy exists - a guard that reads the git index, one that plants faults in the working tree, one that compares the served site with the checkout. That is the whole list.

A skip file holding anything else is a list of things the lane has decided not to check. Every entry needs the reason and the route that does run it, and an entry naming a guard that is not in the tree fails the gate, so the file cannot outlive what it excuses.

## A lane that already has its own gate

Apply the same rule to its own code rather than adopting this one on top of it: a gate that treats a non-zero exit from a guard it could not name as a pass is the fault this file exists to prevent, and it does not matter which script contains it.

## Names come from the sweep, not from its sentences

The gate does not read guard names out of the runner's prose. `check_all --failed-file P --undecided-file Q` writes the names, one per line, and the gate's `gate` command carries `{failed}` and `{undecided}` so a lane's own sweep can name its guards however it likes. Both files are deleted before the run, because a list left from an earlier run would excuse a guard this one never excused.

If a lane's runner has no such flags, the gate falls back to reading the verdict lines - `FAIL <name>` and `cannot decide <name>`, name taken up to the double space. That is the weaker half: a name recovered by splitting a sentence is a name that will one day be the wrong word. On 2027-01-01 a gate took "the test suite" for "the" and deferred a failing suite, which is the fault this whole file exists for.

## Two spellings of one guard compare equal

The sweep names `scripts/check_x.py`; a lane writing its skip file will sooner or later write `check_x.py`. Names are normalised on both sides - basename, without `.py` - so a correct declaration is not refused. dangle's first fix refused a guard that was declared, which is the mirror image of the hole and just as good a reason for a lane to switch the gate off. The selftest has a case for it.

## A declaration is checked, not just found

Three checks, taken from dangle's version: a name that is not a guard in this tree is a problem; a reason too thin to check is a problem; and a declaration for one guard never excuses another.

## Turn off git's background repack in every clone you push from

`git config gc.auto 0` and `git config maintenance.auto false`, in each working clone, before it is used for a landing. Measured in dangle on 2027-01-01: a git command read `.git/objects/pack/pack-9671...pack` while a repack was writing it and got "file is not a GIT packfile". Its landing completed and `git fsck` was clean, and that is what makes it worth a rule rather than a retry - a pack read during a repack can leave a repository that looks fine until it does not, and no guard on a page catches it. Most lanes push from /tmp clones nobody configured, and auto-gc fires on its own schedule inside them.

`land.py` now sets both keys in the clone it lands from and reads them back, refusing (exit 3) if it cannot; it prints "background repack off in this clone: gc.auto=0, maintenance.auto=false" on every run. If a lane does not use land.py, run the two commands by hand in its clone, or take the same two lines into its own push wrapper.

If a pack error appears again, the check is `git fsck --full` in that clone plus a fresh clone from the remote compared against the working tree - not `git status`, which looks clean either way.

## A "proved able to fail" count is a claim about refusals

A census line that counts guards proved able to fail is a claim about refusals, not about coverage. A case that asserts the guard accepts a good input proves the guard is not broken on the happy path and nothing else - and test files open with exactly that case, so taking the first block that names a guard will find the wrong one more often than the right one.

Collect every case that names a guard, prefer one that asserts a refusal, and when none exists run the best available and print it as its own count, with that count as a ceiling on the stronger number rather than an addition to it. A text match for "asserts a refusal" is a floor on the work: say so beside the number.

soc-suite's harness (`scripts/check_guards_fail.py`) cannot express the weaker case at all. Every case declares a fault to plant and the refusal message the guard must print, and a case with no message is refused before it runs (exit 3, naming the guards). Its census prints 0 in that category and says it is the table's shape. A lane adopting this gate should adopt that shape with it, and a lane whose census keeps its own numbers should print both counts.
