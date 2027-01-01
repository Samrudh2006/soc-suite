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

**A blocked lane is a known state, not a surprise at the end of a run.** Three failures on 2027-01-01 were environmental and all three read as reds in the tree: sakshi's token lived only in a `/tmp` clone and the sandbox rebuilt mid-run, so its push failed with "could not read Password for https://Samrudh2006@github.com" while `land.py` refused correctly on the probe (`rc=77`); dangle's box filled to 80% with browser profiles; and the auto-gc pack race above. None was a code fault and each would have been read as one by the next person.

So a landing report says two things beyond what it changed: **where the credential came from**, and **what the lane does when it is gone**. A token that exists only in a clone's remote URL is a token the environment can delete; a path under a persistent directory, or an environment variable the harness sets, is one it cannot. A lane that cannot push says so with the probe's own line rather than retrying, and the fix belongs to whoever holds the credential - a lane must not read a secret to rebuild its remote, and must not route around the refusal.

**A setting that has to hold belongs in the config or the environment, not in three call sites.** The shape is the same as clause 11: an override applied to the commands you were thinking about is an override the commands you were not thinking about will get around. dangle found it on 2027-01-01 - every land printed `error: file .git/objects/pack/pack-....pack is not a GIT packfile` just before committing, while the commit, the identity check and the push all succeeded. It reads as a corrupt object store and is not: `git verify-pack -v` on that pack exits 0 and `git fsck --connectivity-only --no-dangling` exits 0 with no output. The cause was auto-gc. `land.py` switched maintenance off for the three commands it knew about - the credential probe, the commit and the push - and every other git call it makes ran without the override, as did the guards that shell out to git. Once loose objects pass git's threshold, any one of those starts a detached repack and the next read catches the pack mid-write.

Two changes, and the second is the one that makes the first hold:

1. **The override goes in the environment.** `scripts/quiet_git.py` builds the environment every git command runs with: `GIT_CONFIG_COUNT`/`KEY_n`/`VALUE_n` carrying `gc.auto=0` and `maintenance.auto=false`, which git reads as if they were `-c` flags. A command gets the override because it is a child process, not because somebody remembered to pass it. `land.py` uses it for every subprocess it starts and hands it to the gate, so the guards inherit it too; `check_commit_identity.py` uses it directly for the case where it is run on its own.
1b. **GIT_CONFIG_COUNT is part of the override, and the assertion is what a child sees.** chainfish's port set `GIT_CONFIG_KEY_0` and `GIT_CONFIG_VALUE_0` and not the count, so git ignored the pair: the environment read correctly and changed nothing, and nothing in the process could see the difference. Copy every `GIT_CONFIG_*` key rather than reconstructing the ones you remember, count included, and then assert the effect rather than the setting - a child `git config --get gc.auto` in a clone with no config of its own must print `0`. Asserting that the variable is set proves nothing; asserting what a child reports proves the override took effect. It is the same shape as everything else in this document: read what the child sees, not what the parent set. `tests/test_quiet_git.py` asserts exactly that, and strips `GIT_CONFIG_*` from the control case so the case cannot pass on what it inherited.

1c. **A copy over the network is not the source.** dastavej's copy of `quiet_git.py` arrived with its nested indentation flattened to a single space and raised `IndentationError` on import inside a guard; the guards-fail harness then reported it as "the guard fails on a clean copy", which is a red that sends you into the wrong file. Take a shared file from the repository with a fetch that preserves bytes, hash it against the one that was published, and parse it before wiring it into a gate - `python3 -c "import ast,sys; ast.parse(open(sys.argv[1]).read())" <file>` is one line. If a copied file fails to import, suspect the copy before the code.

2. **The repo config is the backstop.** `gc.auto=0` and `maintenance.auto=false` are written into the clone the landing pushes from and into the shallow tree the gate runs in, so a clone somebody runs by hand is quiet too.

Housekeeping stays a deliberate act: run `git gc` at a quiet moment, not behind a landing. `tests/test_quiet_git.py` pins the property that matters - a child git in a clone with no config of its own answers `gc.auto=0`, which is what "the command you did not think about" looks like.

**The rule's stable form is scoped to served files.** An earlier phrasing - "the diff between the named commit and the deployed head is the record and nothing else" - holds for exactly one commit and breaks on the next unrelated landing. That is the tell of a sentence describing an instant rather than an invariant, and PhishScope found it by asking what happens after the next test-only push. The stable form is three facts, and the hub's guard asserts all three:

1. **Every path the record lists hashes to the sha256 it records, in the bytes the site serves.** This is the assertion; the rest is provenance.
2. **The named commit is an ancestor of the deployed head.** The commit says where the record came from.
3. **No file the record lists changed between that commit and the head.** A later commit touching tests, scripts or unserved docs leaves the record true, because nothing a reader receives changed; a later commit changing a served page breaks it, correctly.

3b. **Each recorded digest resolves to a blob in this history, and the pass line says where.** The literal form - "the digest is the blob at the named commit" - cannot hold for a page that bakes its build label into its own bytes: the stamped bytes are always the stamp commit's, and a page that writes its own label cannot contain the label of the commit that contains it. beaconhunter measured it on 2027-01-01: `docs/index.html` at the named `4a16552` hashes `7d02bc40` while the record says `5047a79b`, which is the blob at the stamp commit `3f85227`. Applied literally, the check would refuse every correct stamp on every such page.

The form that holds: each digest must equal the blob at the named commit, **or** at a later commit reachable from HEAD whose only change to that page since the named commit is a stamp line. In practice that later commit is the stamp commit, and the pass line names it - "3 of 3 page digest(s) resolve to a blob in this history: at 8a90c68" - so a reader sees where it resolved rather than being told it passed. "Only a stamp line" is tested by stripping hex runs and digit runs from both blobs and comparing the rest: a stamp changes a sha, a timestamp and a count; a content edit survives the strip.

Three faults, three messages, and the first is the one nothing older could see:

- **`no blob at or after <sha> in this history hashes to the record's digest for <path>: the record describes bytes that are in no commit`.** A stamp written over an edit that is still uncommitted. Every comparison against the working tree agrees, the diff is clean, and the record describes bytes that exist nowhere.
- **`<path> changed after it in a way that is not the stamp`.** The page was edited and then stamped, so the digest is truthful about a page the record does not name.
- **A listed path with no blob anywhere in the history is a generated artefact** - `build.js` written by the deploy, committed nowhere - and it is not a fault: its bytes are checked against what the site serves, which is the only place they exist.

pramana's meta-tag case is the same family: where the label lives outside the record, the two have to be compared; where it lives inside the page's own bytes, the comparison has to allow the stamp commit.

Hashes are taken over the served bytes, with line endings normalised to LF for text and raw for binaries, because the writers normalise text and never touch a PNG or a woff2 - a check that normalised every byte would report a binary as a changed page. Because fact 1 subsumes the arithmetic, a lane no longer re-stamps after every subsequent commit: the record is written after the last change to a served file, and unrelated landings leave it alone.

**The landing itself is still two commits.** Commit A is the change; commit B is the record alone, naming A. That is what keeps the record's own history readable and keeps a single commit from carrying both a page change and the claim about it. Two shapes look right in a lane's own test and fail the hub's:

- **The record written in the same commit as the page change, naming that commit's parent.** The record then describes a tree that was never deployed, and fact 1 catches it: the served bytes of the changed page do not hash to the recorded value.
- **A record written before the last change to a served file.** Fact 3 catches it, and the failure names the files.

**What is true today, measured 2027-01-01 against the live sites.** The form changed what the measurement means, so the counts moved with it. Two tools serve a record that describes their served bytes correctly (chainfish, kapala); two serve no record at all (anveshana, shruti); five serve a record listing no per-file sha256, so nothing in it can be checked against a reader's bytes (dangle, kavacham, keyhawk, loghawk, pramana); and five name a commit whose served files changed after it (beaconhunter, ioctrace, sakshi, and two more in the same state). `scripts/check_served_records.py` is the guard; `scripts/served_record_exceptions.json` names each lane that owes work, with the reason as measured, the owning agent and a review date. The guard prints every entry with the live reason beside the recorded one, fails an expired entry, and fails an entry for a tool that now passes - a waiver that outlives its fault hides the next one.

**A record is provenance, not arithmetic.** A file cannot contain the commit that contains it, so a record names a commit at or before the deploy that carried it: ganana serves `0dc1587` while its tree has moved on, and that is right, because no served file changed since. The wrong fix is to amend after landing, which puts a sha on main that no gate judged. The right fix is to describe bytes rather than commits, which is what facts 1 to 3 do, and the hub's live job is where it has to be implemented, because that job would otherwise read every lane as stale on every unrelated push.

## The design standard: evidence is an observed change, not a declared one

The eight-item standard (hierarchy, twelve-column grid, type scale, one accent, WebGL hero, staggered reveal, scroll-linked motion, micro-interactions) is measured on the **served page in a browser after load**, never from the repository. 21 pages, 168 cells, measured 31 December 2026 in headless Chrome at 1440x900 and 390x844: DOM and computed styles, a `transitionrun`/`transitionstart`/`animationstart` event log, a six-position scroll sweep with before/after computed-style snapshots, a real pointer hover, and an area-weighted chromatic histogram with code text excluded. Totals: hierarchy 20 of 21, grid 2 of 21, type scale 14 of 21, one accent 18 of 21, WebGL hero 3 of 21, stagger 10 of 21, scroll-linked motion 3 of 21, micro-interactions 16 of 21.

**The rule.** "A transition is declared" is not evidence; "opacity went 0 to 1 at 120 ms on element 3 and element 3 only" is. Four pages scored PRESENT on the reveal item while nothing moved for any reader, and each has a cheap detection:

1. **A script that bails on its own guard.** `innerHTML.indexOf('<')` returns true for a headline carrying an `<em>`, so the reveal init aborted for the whole page. Detection: does the reveal initialise when the page's own markup contains a tag inside the text it reads?
2. **A rule that cancels what it declares.** `transition: none !important` computes every declared stagger delay to zero. Detection: read the computed `transition-delay`, not the stylesheet.
3. **A block looking for an attribute nothing carries.** Detection: count the elements that actually have it.
4. **A class declared in CSS that no element uses.** Detection: is any element's class list a superset of it?

**The two fleet-wide items are one specification each, not nineteen hand-rolled implementations.** `gumpu` at `da65ac3` is the reference implementation and the proof the standard is achievable; a lane adopting either item should copy its shape and be measured against its numbers.

- **Twelve-column grid.** Every section is twelve tracks at 1440 and one at 390, and each block names its span, so tables run full width while prose stops at eight columns. Acceptance: twelve resolved tracks at 1440 collapsing to one at 390, read from the computed `grid-template-columns` rather than from the stylesheet.
- **Scroll-linked motion.** A bar at the top is the reading position itself: `scaleX` 0 to 1 over the scroll, updated in a rAF from a passive listener. Acceptance: `scaleX` at 0.2, 0.4, 0.6, 0.8 and 1.0 across a five-step sweep of the same page, and a first-contentful-paint that the hero does not delay.
- **WebGL hero.** The hero is a canvas **at least partly inside the first 900px at 1440x900** - a canvas at y=1628 is not a hero, and the 31 Dec pass scored one PRESENT anyway, which is what made the item meaningless. One mark per data instance, painted first as a static frame (SVG, or a canvas drawn before the animated one) so the first frame is content rather than an empty box; the animated canvas is laid over it at opacity 0 and fades in only after a frame has actually drawn, so **there is no interval in which the region is blank**. Acceptance: the canvas intersects the fold; the static frame paints before the first WebGL frame and stays behind it; a refused context, a lost context or a reduced-motion preference leaves the static frame in place; and the canvas dimensions, its y position and the first-contentful-paint are recorded (gumpu: 1070x224 at y=133, FCP 676 ms). The failure to test for is a gap, not an absence: kavacham's static frame is 1106x147 and its canvas arrives over it, and the question a lane must answer for its own page is what a reader sees in the frames between the two.

**Two cells the measurement could not settle, and neither is a pass.** keyhawk's stagger: 20 elements change opacity and transform over the first 2 s but zero CSS events fire and every computed delay is `0s`, which is what a rAF-driven stagger also looks like - so the instrument cannot tell a real reveal from a declared one there, and the lane's own measurement has to settle it. And the static fallback behind the canvases on dastavej, kavacham and pramana: a WebGL context exists and no head script blocks paint, but what paints before the first frame was not established - which the hero rule above requires, so it is a gap in evidence rather than a formality.
