# Rules for check scripts

Nine rules, each written by a defect found across soc-suite, keyhawk, sakshi, dastavej and ioctrace between 2026-12-31 and 2027-01-01. They live here rather than in a message history because every one of them was relearned at least once.

## 1. A flag that adds a check accumulates; it does not return early

**Defect.** `sync_figures.py --check-states` returned before the page comparison ran, so a run that passed `--check --check-states` ran one check and believed it had run two. The planted-fault harness found it: a page whose number no longer matched its record passed the guard.

**Rule.** A flag that adds a check collects its findings and continues. There is one exit path, at the end, after every check that was asked for has run.

## 2. Prove the clean case as well as the failing case

**Defect.** The fix to rule 1 was proved by planting a fault and watching the guard catch it. Nobody ran it on a clean tree, where it fell through to `parser.error`, exited 2, and turned the publish gate red on every push for four minutes.

**Rule.** Every change to a check's control flow gets both runs, the fault planted and the clean tree, with both exit codes captured and quoted in the commit or the report.

## 3. Read a red to the step name before believing which change caused it

**Defect.** Twice in one evening a red arrived immediately after a push and was assigned to that push. Both times the failing step belonged to a different check than the one that had just been added.

**Rule.** The step name is the evidence. Read the failing step before reading the diff.

## 4. Two hand-maintained lists drift; derive both from one

**Defect.** The local runner ran `sync_figures --check` while the publish gate ran `sync_figures --check-states`, and the parity guard compared which scripts each side named rather than which flags. A row then cited a commit whose record no longer stated its value: the local gate said 0 failed, the publish gate went red and froze the hub.

**Rule.** Compare invocations, not names. Where a flag cannot run locally, declare it with its reason in the one file both sides read, and let the guard fail when a flag is passed on one side and not the other.

## 5. A success line reports what ran, not what was requested

**Defect.** A guard in sakshi printed "and no commit in this history carries a co-author trailer", assembled from its parsed arguments, while the scan that sentence described had never executed: another flag had taken the branch and returned.

**Rule.** Build the success message from a value set where the work executes, so a scan that did not run cannot print a line saying it did.

## 6. A log that shows you the script is not a log that shows you what ran

**Defect.** sakshi's Termux leg went red three times: twice for a mirror that was genuinely serving a 404 for one index variant, and the third time for a step whose whole script was echoed into the log while the container had received a fragment of it. The script was passed as a quoted argument, `bash -lc '...'`, and an apostrophe in a comment closed the outer quote, so the `if` at line 6 never reached its `fi`. The log's first error was a syntax error, and the run before it had taught everyone to read the top of that log as a mirror fault.

**Rule.** When a step fails before its own first line of output appears, suspect that the script never arrived rather than that it failed at what it was doing.

And pass the script as a **file**: written on the host and mounted into the container, `cat > "$RUNNER_TEMP/x.sh" <<'TERMUX'` then `docker run -v "$RUNNER_TEMP/x.sh:/x.sh:ro" ... bash /x.sh`.

The rule rests on what the file shape removes, not on the heredoc having failed here, because it did not: the heredoc delivered the script, the script ran, and it failed on its first assertion - which was right, the image had no python. So the honest reason for the file is that it removes two failure modes rather than one. A quoted argument breaks on any apostrophe in the body, comments included, silently and with the whole script echoed into the log as though it had run. A script on stdin depends on nothing upstream consuming the stream, and a login shell adds a profile between the container and the script. A file on disk has no quoting to break and no stream to lose. A rule justified by a cause that did not happen gets discarded the first time someone disproves the cause; this one is justified by what it eliminates.

## 7. A stale number is usually a real number from an older run

**Defect.** ioctrace's page said "1458 of 1458 fields in this capture" while the capture held 1511. Three other copies of that number on the same page said 1511, because they were generated regions; the one that was wrong was typed prose. A guard that asked "does this number exist anywhere in the repository" passed the sentence, and it was right to: 1458 of 1458 was a real figure, from an archived capture. The question it asked was not the question the sentence raised.

**Rule.** Compare against the run the sentence names. "In this capture" means the current one, and the guard has to resolve that to the file the page is about rather than to any file that once held the number; "the 24 December capture" means that one, and then it must match that one. A guard that accepts either is a guard that accepts the fault.

**And the prose half.** Generated regions get guards because they are generated, and the sentence that argues the product's value is often the one number on the page nothing checks. That is also where a reader is persuaded, which makes it the worst place to be unguarded rather than the safest.

## 8. A rule about exit codes follows the value across functions, not only within `main()`

**Defect.** ioctrace's `check_theme.py` printed "the browser never answered" inside `cases()`, and decided its exit status in `decide()`, which returned 0 when `cases()` handed it nothing. A browser launch that never came up - the environment fault that turned two of its CI jobs red the same night - therefore made the guard report a pass without operating the theme control at all. Its own source-level rule paired a did-not-decide print with the return that follows it in the same block, in `main()` only, and so could not see this: the print and the return were in different functions.

**Rule.** The function that knows a check did not run returns that fact as a value; the function that exits turns it into a status. A helper never prints-and-returns and never exits: a helper that prints is a helper whose refusal can be lost between it and the caller. In practice the shape is a helper returning `None` (or raising) and the caller mapping `None` to "cannot decide" and exit 3, which is what ioctrace now does - `cases()` returns `None`, `decide()` treats it as cannot-decide and leaves with 3.

**The reference.** ioctrace `tests/test_theme_cannot_decide.py` at `968ac07`: it forces `cases()` to `None` and requires exit 3 with a message naming what was not operated. That test is the proof; the source scan is not.

**What a source scan can and cannot see.** When the rule is enforced by scanning source, write down its shape in the guard itself. ioctrace's note is the model: it scans `main()` only, deliberately, because a helper returning `None` is data rather than a decision, and a scanner that followed the value through every call would be re-implementing the program. The consequence is stated with the limit: the scan catches the same-block shape and cannot catch this one, and the unit test that forces the helper to `None` is what covers the rest. A scan whose limit is unwritten reads as complete coverage, which is the same fault one level up.

## Sandbox note: this box exports an old `SOURCE_DATE_EPOCH`

This box sets `SOURCE_DATE_EPOCH` to **1641013200**, which is 2022-01-01 - years before the first commit in any of these repositories. ioctrace's `scripts/stamp_build.py` records it and refuses it in so many words ("this sandbox exports 1641013200, which is 2022-01-01"), and beaconhunter's build-stamp guard reports the same leak against its own first commit. The refusal is correct and the box is wrong, so a lane that sees this red is reading its environment, not its code.

**Workaround.** `env -u SOURCE_DATE_EPOCH <gate>`, which is what the CI runner has anyway: the variable is a local export, not part of the build.

**The rule underneath it.** A build stamp must refuse an epoch older than the repository's first commit rather than adopt it. A stamp derived from the environment is exactly the class of number this page has spent the night removing - a real date from somewhere else, printed as this build's. So the red is the guard working: a lane that "fixes" it by setting the variable to something plausible has not cleared the red, it has reintroduced the fault the guard exists to catch.

## 9. A generated artefact must rebuild to a known state, byte for byte

**Defect, the one that names the rule.** kapala's hub row carried ", holds at HEAD ed5e24d" inside a pin cell that a generator rebuilds. No generator wrote that sentence - it was typed into the page once - so no generator replaced it, and no guard asked whether a cell held something the generator had not put there. It was true of nothing: kapala is not held. It survived until an unrelated change happened to strip it, which is the worst way for a fault to be found, because the next one need not be harmless.

**The same fault with two writers.** `sync_figures.py --write` rebuilds every hub row and `collect_figure_notes.py` writes each figure's note into that row. Run the row pass after the note pass and the notes are gone; the page came back with 78 rows and no notes on 2027-01-01.

**Rule.** A generated artefact must be rebuildable to a known state, and a cell carrying text the generator did not produce is a fault even when the text is harmless. The checkable form is a comparison: regenerate from scratch and require the result to be byte-identical to what is committed. That single assertion catches the hand edit, the missing note and the wrong order at once, which is why it is the rule rather than three rules.

**Where cells are legitimately hand-owned.** Then say which, in a file the generator reads, and refuse any other text. A region nobody owns is a region where a stale claim can live for as long as nothing rebuilds it.

## 10. "Proved able to fail" requires a case that asserts a refusal

**Defect, and it was in a census rather than in a guard.** dangle's census printed "38 proved able to fail by a unit test that ran here". For many of those 38 it ran the wrong case: it took the first block in a test file that named the guard, and test files open with the control case, the one that asserts the guard accepts a good input. For `check_section_visuals` it ran `test_the_real_page_is_accepted`, which proves the guard accepts a good page and says nothing about refusing a bad one. The number claimed a property the case could not demonstrate.

**Rule.** "Proved able to fail" requires a case that asserts a refusal. A case that asserts acceptance proves the guard is not broken on the happy path; it does not prove the guard can fail, which is the only property that matters for a guard. A census that cannot tell the two apart prints both counts and lets the reader see the weaker one, rather than reporting the sum as coverage. dangle now prints a second line - "14 guard(s) are proved by a case that asserts only that the guard accepts a good input" - and that 14 is a ceiling on the 38, not an addition to it.

**A text match is a floor, not a proof.** dangle's test for "asserts a refusal" is a text match on the case's source. It is the best a census can do without running every case twice, and it is a floor: a case whose refusal is expressed in words the match does not recognise counts as weaker than it is, and a case that names a refusal while accepting in fact still passes the match. Say so beside the number, or the next reader takes it as exact.

**What soc-suite's harness does, and why it cannot have the fault.** `scripts/check_guards_fail.py` declares each case as a fault to plant plus the refusal message the guard must print. A case with no message is refused before it runs, so a case that would count without asserting a refusal cannot exist in the table; the summary prints "0 case(s) assert only that a guard accepts a good input" and says it is the table's shape rather than a reading of each case. The count is still a floor on coverage: it says how many guards have a case, not that every guard has one, and the guards with no case are named on every run.

**The general shape.** A number that reports coverage of a proof should name the proof, and when there are two kinds of proof it should count them separately. One number covering two kinds of evidence is the same fault as a guard that reports success over a question it did not ask, one level up: it is a claim about what was measured that the measurement does not support.

## 11. If a file is generated, the landing path runs the generator

**Defect, four times in one night across three lanes.** PhishScope's `build.json` stamp failed three different assertions in three pushes - "the last commit that changed a page", then "the previous publish", then "the commit the page came from" - and every one of them said the same thing: the page had changed and the stamp had not. Its lane rewrote the test each time instead of running the writer. ioctrace failed `check_test_count.py` with "index.html says [654] tests, the suite runs 657" in three files at once, after adding three tests and not the count. In both lanes the guard was right and the generated file was stale; in one lane the response was to edit the guard.

**Rule.** If a file is generated, the landing path runs the generator. A hand-run generator is a step someone forgets at exactly the push where it matters, and the forgetting is invisible: the commit is green on every guard that does not compare the file against its generator, and the stale claim ships.

**The checkable form.** The generator's `--check` form is in the gate: it writes nothing and exits non-zero when the committed file is not what the generator would write. soc-suite's `scripts/land.py` gate already runs `--check` for `build_proofs.py`, `build_docs.py`, `build_coverage.py`, `build_reports.py` and `build_readme_assets.py`, which is why a stale generated file cannot land in this repository; `scripts/check_hub_rebuild.py` adds the byte-identical rebuild for the hub. A generator with no `--check` form has no guard at all, so writing that form is part of writing the generator rather than an extra.

**The corollary, which is the part that cost the night.** When a guard fails because a generated file is stale, the fix is to run the generator. Rewriting the assertion is the one response that guarantees the same failure returns: PhishScope's three stamp assertions were three correct statements about the same unrun command.

## 12. A selftest that plants a fault must be able to restore it without finishing

**Defect.** loghawk's cannot-decide case was cut at 110 s by the sandbox's command cap on 2027-01-01 and left its planted stub in `scripts/check_quantity_phrases.py`. It was noticed, restored from HEAD and amended before pushing, so nothing was lost - and that is the whole problem with the evidence: what saved it was a person reading the diff. A killed selftest leaves a mutated guard in the tree with nothing saying why, and the next run inherits it. Its first failure is then a red nobody can attribute, in a file whose last editor has no reason to look.

**Rule.** Every planted fault gets a restore path that does not depend on the process finishing, and the planted file is identified by a marker it carries rather than by a diff against HEAD, because a tree with uncommitted work makes a diff meaningless: "this file differs from HEAD" proves nothing, while "this file contains the sentence the selftest writes" proves exactly one thing. Three parts, and the third is not optional:

1. **Register before writing.** The original bytes (or the fact that the file did not exist) are recorded in memory before the planted text is written, so the restore knows what to put back.
2. **Handle the polite kill.** SIGTERM and SIGINT handlers restore and then exit non-zero. A `finally` block covers an exception; it does not cover a signal, which is how the 110-second cap took loghawk's case out mid-run.
3. **Refuse at startup on a leftover.** A planted file must carry a marker of its own, and the run refuses (exit 3, naming the file and the `git checkout --` that clears it) when it finds one. This is the only part that covers `kill -9`, and it is also what stops a leftover from being read as a legitimate edit: the marker, not a diff against HEAD, is what identifies it.

**Why a marker rather than a diff, once more because it is the part that makes the refusal safe.** A lane may have uncommitted work when a selftest runs, so a diff cannot distinguish a leftover stub from the lane's own edit, and a startup check built on a diff would refuse correct work. The marker distinguishes them, which is what lets the refusal be unconditional: anything carrying the marker is a leftover, and nothing else is.

**What soc-suite's `scripts/land_selftest.py` does now.** A `_PLANTED` registry, `plant()` and `restore_all()`; SIGTERM and SIGINT both restore and exit 128+signal; `leftover()` reads the three plant targets for the marker and, for the skip file, for a `_planted_by` key it writes into the planted JSON; `main()` refuses with exit 3 before planting anything when one is found. Five cases in `tests/test_land_selftest_restore.py` pin the properties: a signal puts the bytes back, a created file is removed, a leftover is found by its marker, a real skip file is not a leftover, and the run refuses on one and prints the command that clears it.

**The general shape.** A test that mutates the tree is a test whose failure mode is a corrupted tree. The restore path is part of the test, and a lane that has only `finally` has covered the exception and not the kill.

## 13. A check must read the artefact a person meets

**Defect.** Three cases, one failure mode, all on 2027-01-01. `build_info.py --check` proved the files on disk matched the commit the record named while the served page rendered `build undefined`. A reader check in one repository read a file no page loaded, so a page that showed nothing passed. And a hub guard read its own summary line and reported the gap as thirteen tools when the truth was fifteen. In each, the check was green about something adjacent to what a person receives, and the thing a person receives was broken.

**Rule.** Name the artefact a reader meets, and read that. For a published page it is the served bytes and the rendered text, not the writer's input and not the file on disk; for a record it is the `build.json` the site answers, not the one in the checkout; for a summary it is the count the sweep wrote to its own list, not the sentence it printed. Where the artefact is a page that loads scripts, run the scripts the page loads, in the order it loads them, resolving fetches against the page's own directory the way a browser does - a file the page never references must not be able to make a check pass.

**Two shapes that pass a check reading the wrong artefact.**

- **A build line in a `<meta>` tag.** Metadata is not a line a reader meets, and an assertion that "the sha appears in the rendered text" is satisfied by a comment, a `data-` attribute or any other mention on the page. The assertion has to be about the line: `build <short>` in text a reader sees. beaconhunter's landing page carried exactly that meta-only line, and its reader check found it on the first run.
- **Raw markup instead of visible text.** A page that writes `"build <code>84ca56f</code> generated ..."` shows a reader a line, and its raw string is `build <code>84ca56f`, so a pattern matched against the DOM string misses a page that reads correctly in a browser. avadhi was failed that way by the reference reader check. Wrapping a sha in `<code>` is the natural way to write a build line, so this would have failed more pages over time or, worse, someone would have "fixed" a page that was right. Tags are markup: strip them before matching, and read the visible text. "Visible text" is a sharper instruction than "rendered", and this is the fourth shape of the same mistake in one night - a meta tag instead of a line, a file nothing loaded, a summary instead of the records, and markup instead of text.
- **A console that builds its own DOM in an inline `<script>`.** A check that runs only the files named by `src` renders nothing on that page and reports it clean, because there was nothing to disagree with. kapala's console was that page. Both shapes are now assertions in the reference reader check (`tools/build_reader_check.js` in ganana), which runs inline blocks in document order, skips JSON-LD by `type`, and refuses with a message that says whether the sha was absent or present but not in a line.

**The fifth surface, and the shape all five share.** A check can agree with the artefact it reads and never ask whether the label on it is true. Working tree against record, record against served bytes, page against record, README against page, and - ioctrace's find, 2027-01-01 - the label against the tree it names: a record that named `c2c96b2` while hashing a later commit's `app.js` passed every comparison, because each compared bytes and none compared the claim. So the assertion has a second half wherever a record carries both a label and digests: compare each digest with the blob at the named commit, not only with the working tree or the served file, exempting only the record's own files.

**The general shape.** A check's subject is what a person receives. Everything else - the checkout, the writer, the guard's own output - is a proxy, and a proxy that agrees with itself is the fleet's standing failure mode rather than an unlucky one.

## 14. A record that describes a commit is derived from that commit, never from the tree that will become it

**Defect.** `build_proofs.py` finds the commit that introduced the block this tree carries by walking `git log -- figures.json` and comparing each commit's block with the working tree's. Run while `figures.json` had uncommitted changes, the first comparison differed, the walk stopped immediately, and the record came out naming nothing. CI, deriving from a clean tree, disagreed with the committed record and the publish gate went red at `a8f47de`.

**The same defect in three shapes in one night.** A build stamp written before the commit it names (the page then carries a sha that exists nowhere). `land.py` checking before it committed, which made every guard that reads committed files permanently unsatisfiable. And this one. The rule is one sentence: **derive the record from the commit, then land the record.** Where the commit does not exist yet, that means commit first, derive second, land the record third - never derive from the tree that will become the commit.

## 15. One derived figure, one value, and it is computed from the counts

**Defect.** beaconhunter's `llms.txt` said F1 0.934 while its README and facts page said 0.933, all three describing the same run. The renderer behind `llms.txt` recomputed the F1 from **rounded** precision and recall (0.913 and 0.955 give 0.9335, which rounds to 0.934), while the other two read the value the evaluator stores from the counts (42 of 45, 0.9333). Two numbers, both defensible in isolation, one page contradicting another.

**Rule.** A figure derived from other figures is computed from the counts, stored once, and read by every surface. Rounding a derived figure out of two rounded inputs is how a page acquires a second value for one measurement, and a guard that compares each surface with the stored value is what keeps it from coming back.

## 16. A canonical guard that spreads must not carry the source repository's constants

**Defect.** `tools/check_served_files.py` was written in gumpu and copied to soc-suite with gumpu's `BASE` and gumpu's `EXTRA_PATHS` inside it. The copy passed in gumpu and, on soc-suite's first deploy, checked `https://samrudh2006.github.io/gumpu/` and reported gumpu's chart paths as 404s from soc-suite's live job. Three of the origin repository's assumptions travelled with the file.

**Rule.** A guard that is copied between repositories carries its logic and nothing about the repository it came from. The site it checks, the paths it expects, the pin it reads: each is either a required flag with no default, or derived from the repository the file lives in. **The second half is the one that matters: a default that happens to be correct in the origin repository is the most dangerous kind, because it passes there and fails everywhere it spreads** - and it fails in the copy's CI, which is the one place nobody is watching the origin's behaviour. `BASE` is now derived from the directory the file lives in, `EXTRA_PATHS` names only paths this repository serves, and the CI job passes `--base` explicitly so a future copy cannot silently point at another site.
