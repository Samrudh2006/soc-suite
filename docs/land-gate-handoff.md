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

## The publishable-page standard: a page must be able to name its own build

Measured on the live pages on 2027-01-01 with a cache-busted read of `build.json` at each site root. Of the sixteen tools the hub lists, nine name a commit, three serve a record that cannot, and four serve no record at all. Six different key names are in use for the same fact (`commit`, `sha`, `build`, `generated_from_commit`, `short` alone, `digest`). A reader asking "which build is this" therefore gets an answer from some pages and nothing from others, on pages whose whole argument is that their numbers are checkable.

So this is one standard rather than sixteen habits, and normalisation is part of it rather than a suggestion: `commit`, `generated`, `files` - one spelling, and the reader check reads that one. A lane using a different key is not wrong today and becomes wrong the moment anything reads every page uniformly, which is exactly what the hub's live job does. The rename is one line in the writer and one in the reader; the point of doing it now is that nine lanes are already close and none of them will be cheaper later.

A published page carries all four of these:

1. **A build record at the site root.** `build.json`, served, naming at least `commit` (the full 40-hex sha of the commit whose tree the served files match), `generated` (UTC ISO-8601, when the record was written), and `files` (an object mapping each served path to the sha256 of the bytes served). Extra keys are the lane's business; these three are the standard. A record that cannot name its own commit says so in its own text, as `ganana`'s does, rather than leaving the field out.
2. **A rendered line, in the page's own words.** Read from that record at load, in the shape `build <short> generated <when>, <n> files hashed`. It must render no `undefined`, no `NaN`, no `[object Object]`, and no empty sha. A stamp that renders undefined is worse than no stamp, because it looks like a stamp - `ganana` served `build  generated undefined, undefined files hashed` for its first hour.
3. **A reader check in CI.** The reference is `ganana`'s `tools/build_reader_check.js`, run as a CI step after the build record is written. Its interface is three flags and nothing else:

       node tools/build_reader_check.js [--dir <repo>] [--page <html>] [--record <json>]

   `--dir` defaults to the repository the tool lives in, `--page` to `index.html` and `--record` to `build.json`, both relative to `--dir`, so the same-directory case works with no arguments. It reads the script order from the page's own `<script src>` tags, in document order, because that is what a browser does - a console that loads six scripts in order needs no flag for it. It searches the page's static text as well as what the scripts write, because some pages bake the stamp into the markup instead of rendering it. The three assertions are unchanged: nothing renders `undefined`/`NaN`/`[object Object]`, the record's commit appears in the page, and no script threw. Exit 0 clean, 1 defect, 3 nothing to check, and the 3 names the path it looked for.

   **The fourth assertion, and the one the standard exists for.** Where a page paints its build from something other than the record itself - a `<meta>` tag a stamp writes, a string baked into the markup, a second stamp file - the reader check must compare that source against the record, not only against the rendered text. Otherwise it proves the page can render a sha and says nothing about whether it is the right one. pramana's page is the case: it does not fetch `build.json` at all, it paints `#build` from `<meta name="pramana-build">`, so the stamp and the record are two files that can disagree. Its check proves both directions before landing - a page painting `String(undefined)` gives exit 1 with "a field rendered undefined" and "build.json names commit 2197f53 and the page never shows it"; `index.html` stamping `0000000` while the record names `2197f53` gives exit 1 with "the page says it is a build it is not"; the tree as it stands gives exit 0, "the page shows build 2197f53".

   **Three stub defects the reference carried, and the reason it is parameterised now.** Its first version was written for one page: `document.documentElement.classList.add` threw because `classList` was only materialised on second access, `window.addEventListener` did not exist, and `location.hash` did not exist. All three surfaced the moment another lane's page was loaded, and none of them was the lane being unusual - they were the reference being written for one repository's shape. A lane that has to change this file's logic rather than pass it a path is reporting a defect in the reference. Two lanes hit the same-directory assumption independently - ioctrace's console loads six scripts, beaconhunter's page and record are both under `docs/` - and the answer was the interface above, not two forks. Exercised on three layouts on 2027-01-01: its own repository with no arguments, ioctrace's `--page console.html` with six scripts in order, and beaconhunter's `--page docs/demo/index.html --record docs/build.json` and `--page docs/index.html`. The last two returned findings rather than crashes, and the findings are real: beaconhunter's `docs/index.html` shows no commit at all while `docs/build.json` names 735af4f, and ioctrace's `console.html` shows a version ("ioctrace 1.1.392") where the record names a commit.
4. **Deploy evidence in the landing report.** After the deploy, the served `build.json` is read with a cache-buster and must name the commit the tree carries (or, where the record cannot name its own commit, the commit whose files it describes). The report says what the served record says, not that the push succeeded.

**The rule's actual form.** "The diff between the named commit and the deployed one is the record and nothing else" is equivalent to "the record is exactly one commit behind". That is worth stating because it tells a lane what its landing path must do rather than leaving it to infer: the stamp runs inside the landing, in the commit before the one that carries the record, and nothing else lands between them.

**What is true today, measured 2027-01-01 with each clone fetched first.** Fifteen of sixteen tools do not meet the standard; one does. Three categories, because they need three different changes: three serve no record at all (anveshana, shruti, and dastavej at the time of the count), one serves a record whose commit key carries a URL rather than a sha (kavacham), and eleven serve a record naming a commit more than one behind their deployed head - which is not a wrong number but a stamp that does not run in the landing path. `vajra` was the one compliant tool at the time of the count - and it is no longer, because a lane landing a page change without its stamp flips a tool out of compliance within the hour. The table is a worklist, not a verdict: it changes as lanes land, and the guard is what keeps it honest. `scripts/check_served_records.py` is the guard, and `scripts/served_record_exceptions.json` names each lane that owes work, with the reason, the owning agent and a review date; the guard prints every entry on every run, fails an expired one, and fails an entry for a tool that now passes.

**Who owes what, from the measurement.** Serving no record, and needing the writer: sakshi, anveshana, shruti, dastavej (and, outside the hub's sixteen, chhanni and uptime-monitor). Serving a record with no commit, and needing the field plus the rendered line: loghawk (`digest` and `files`), overmatch (`files`), kapala (`files`). Naming a commit under a non-standard key, and owing the one-line rename plus the rendered line: beaconhunter, PhishScope, ioctrace, keyhawk and pramana (all `commit`, so only the line), kavacham (`commit` and `sha` - drop the duplicate), vajra (`build` to `commit`), dangle and chainfish (`generated_from_commit` to `commit`). Each of those is its own lane's change through its own gate; nobody edits another lane's repository for this.

**A record is one commit behind by construction, and that is correct.** A file cannot contain the commit that contains it, so every lane that adopts this serves a record naming the commit before the deployed one: chainfish served `6f51220` while its tree was `d08c0e9`, ganana serves `0dc1587` while its tree is `89476d7`. Both are right - the record names the commit whose files it describes, and the only difference between the two commits is the record itself. The wrong fix is to amend after landing, which puts a sha on main that no gate judged. The right fix is in the comparison: **the served record's commit must be an ancestor of the deployed commit, and the diff between the two must be the record file and nothing else.** That keeps staleness detectable - a record naming a commit two pages behind fails the diff test - while a one-behind-by-construction passes on the file list. It is the difference between a rule that is checkable and a rule every lane quietly exempts itself from, and the hub's live job is where it has to be implemented, because that job would otherwise read every lane as one behind on every deploy.

**Both stamp positions are accepted, and only one of them on a clean tree.** chainfish found that its gate accepted only the post-landing stamp position, which would have refused every landing that carries a stamp; the previous landing passed by accident because its record named the previous commit. The rule: the post-landing position is always accepted, and the pre-landing position is accepted only while the tree carries a page change. A stamp rewritten over a clean tree is still refused, because nothing changed that a stamp could be recording.

**What is not in scope.** Nothing here asks a lane to change its design or its palette, and nothing here is a reason to edit another lane's repository. The standard is a floor on the record and the line, not a template for the page.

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
