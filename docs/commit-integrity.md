# A commit must carry the bytes its message describes

**The common failure is a stale index entry, not corruption.** A file is edited, staged, and
the commit goes out with the previous blob while the message describes the change that is
not in it. That is silent, it happens on ordinary edits, and it produces the worst kind of
wrong commit: one whose message claims something the diff does not show. Corruption is the
rare, memorable cousin - a NUL-filled blob of exactly the right size, which passes every
size check, every staging check and `git status`.

Both are caught by the same comparison, and it is the one to have in the commit path:
**hash `HEAD:<path>` after committing and compare it with the working file, for every file
the commit touched.** loghawk's post-commit check caught exactly the ordinary case this
morning - `HEAD:scripts/import_sigma.py` at `bba9b38` while the working file hashed to
`032c697` - and the commit would otherwise have gone out describing a change it did not
contain.

`push.sh` makes both comparisons: the index against the working tree before the commit, and
`HEAD` against the working tree after it, over `git diff-tree --no-commit-id --name-only -r
HEAD`. A commit that fails either is refused and nothing is pushed.

## A cache key is proved against the collision

loghawk replaced an mtime-based cache key with a content digest and proved it the only way
that counts: a checkout with no `.git`, one file edited in place at the same size with its
mtime restored to the nanosecond, and the key changed anyway. **Prove a cache key against
the collision, not against an edit** - an edit is the case the key already handles, and the
collision is the case it exists for. Same shape as every guard in this repository: the
mutation has to be the one that would fool it, not the one that is convenient.

## A guard that reads a record the run rewrites later is measuring yesterday

dangle hit this a third time: `check_readme_row_numbers` ran before the sweep wrote the new
count, so it compared the new README against the old record and reported a fault that did
not exist. Order the checks after the writes they read, or have the writer own the check -
which is why the figure generators here are run by the pin move itself rather than by a
person remembering the order.

## The operator's own safety check is where the write hides

Two commands in one night wrote when the operator meant to look. `push.sh` with no paths
committed a "noop". `move_pin.py <tool> <commit> --console --dry-run` wrote the manifest,
`PROVEN.json` and the PINS dict, then returned at the dry-run line before `figures.json` -
three of the four records, three times, each one a dry run deciding whether a move was safe.

The class is worth naming because of where it lands: a person reaches for a dry run *instead*
of the thing that writes, so the side effect sits exactly where nobody looks for one, and the
damage is the state the dry run existed to avoid. Two rules follow, and they are cheap:

- **The looking path writes nothing.** Not "writes less", not "writes only the cheap files".
  A dry run that writes is a move with a shorter report.
- **The writing path announces itself.** A move writes a journal before its first record and
  removes it after its last, so an interrupted move names its own command on the next run
  instead of leaving the next reader to work out which records moved.

A test for a dry run has to reach the writes, or it proves nothing. The first version here
drove a commit whose bundle check failed, so the script exited before the code under test and
the test passed against the broken version - the same fault as a guard that selects only the
members it already agrees with. Drive the case that would have written.

## A test's precondition has to exist where the test runs

Two lanes hit this in one morning: dangle's suite imported `fcntl`, which Windows CI does not
have, and two tests here called `move_pin` against a loghawk clone beside the repository that
the runner never checks out. Both were green locally and red in CI, and in both cases the green
was about the developer's machine rather than about the code.

A test whose precondition exists only on the developer's machine reports on the developer's
machine. So: skip when the precondition is absent, the way the bundle-check test here already
skipped when there was no clone to compare against; and when a test needs a clone, an OS
facility or a running daemon, that is a reason to skip, never a reason to assume it is there.
The same rule decides where a check belongs: whether a pin move is unfinished is a fact about
this repository, so it is refused before the clone is required, not after.

## A green run against the working tree says nothing about the commit

Two repos hit this on the same day, in opposite directions, and the rule that covers both is:
**git add first, then the checker, then the commit.**

- pramana's row guard read README out of a git ref while precommit handed it the index. A row
  added by hand passed when the guard was run directly and was rejected at commit, because the
  two commands were reading two different versions of the same file.
- loghawk's `check_readme_row_numbers` resolved its file at `origin/main`, so the commit that
  fixes a stale row could never pass the guard that checks it - the fix was invisible to the
  check until it was already pushed.

The general shape: a guard reads whatever version of a file its author happened to reach for,
and the working tree, the index, HEAD and `origin/main` are four different answers. A check is
only about the commit if it reads what the commit will contain. So stage first, then check, then
commit - and when a guard must read a ref, say which one in its failure message, because "the
file does not say X" is unusable without knowing which file was read.

## The build says which guards it did not run

A workflow runs the checks someone remembered to wire into it. `scripts/check_all.py` runs
every guard that exists, which is a different set - on 2026-12-30 it enumerated 25 guards in
this repository and a push reached 14 of them. The other 11 were not failing and not passing;
nothing ran them, and "all guards pass" was true and narrower than it looked.

The fix is one entry point with two profiles:

- **Full profile** (no flag) runs every guard: `check_*.py`, `render_*.py`, every
  `build_*.py --check`, `sync_figures.py --check`, then the test suite. This is what a push
  runs, and what a developer runs before saying a change is green.
- **`--profile ci`** runs every guard that can run in a build, and skips the rest *by name*.
  Each skip is an entry in `CI_EXCLUSIONS` holding two strings: why the guard cannot run in
  the build, and the route it runs by instead - a workflow job, the assistant's sweep, or a script
  that runs before every commit. The skipped guards print by name before the run and are
  counted in the verdict line:

  `all guards pass (20 run, 5 excluded from this profile by name above)`

- **An exclusion that names no guard fails the run.** Without that, the list rots: entries
  survive the guard they described, and the verdict keeps counting a skip for something that
  no longer exists. `tests/test_check_all_profile.py` holds both directions - a stale
  exclusion fails, and an excluded guard is skipped and counted.

The five exclusions here as of 2026-12-30, each with the route that runs it: `check_live`
(the deployed site does not exist until after the build deploys; runs in the `pages.yml` live
job), `check_build_stamp` (fetches each site's `build.json`; runs in the assistant's sweep, which is not a GitHub cron and so is not subject to the scheduler's delay),
`check_pins` and `check_quotable` (need the tool repositories cloned; run in `figures.yml`),
and `check_staged` (reads the git index, which a fresh checkout does not have; runs in
`push.sh` before every commit).

Two rules make it worth copying rather than re-inventing:

1. A guard that is wired nowhere is a failure of the repository, not of the guard. Count the
   guards that exist, not the guards a workflow names.
2. Never let a profile skip something silently. A skip that is not printed and counted is
   indistinguishable from a pass, which is the fault this section exists to remove.

## A number can be in the source and in the wrong role

The row guard used to ask one question: does this number appear somewhere in the file the row
cites. On 2026-12-30 that passed a row that had been wrong for hours: it stated "precision
0.9500 / recall 0.9404 ... against 0.9562 / 0.9334". Every one of those numbers existed at some
pin - 0.9404 as a *recall* at one commit, 0.9562 as a *precision* at another, 0.9334 as a
*recall* at a third - and the F1 the first two imply is 0.9482, not the 0.9334 the row printed.
Three runs had been folded into a sentence that read as one measurement, and the check that only
asks "is it there" had nothing to say about it.

So the guard now also asks two more questions, per clause of the row: is the field the number is
stored under the word the row puts in front of it, and is an F1 stated beside a precision and a
recall the F1 those two imply (tolerance 0.002). What it says when a row gets that wrong, from a
mutation run against the corrected row:

    - ROLE 'The cutoff is a choice': states 0.9667 as a recall, and the source stores that number under precision
    - ROLE 'The cutoff is a choice': states 0.9186 as a precision, and the source stores that number under recall
    - ROLE 'The cutoff is a choice': states 0.9186 as a f1, and the source stores that number under recall
    - F1 'The cutoff is a choice': states precision 0.9186 / recall 0.9667 / F1 0.9186, and the first two imply 0.9420 - the three are not one measurement

`tests/test_readme_roles.py` builds the smallest repository that reproduces the shape and asserts
all four lines, so the check cannot be removed without the suite going red.

## A pin budget in commits measures how busy a lane was

The console pins had a budget of fifteen commits, and on 2026-12-30 the sixteen pinned tools sat
between 0 and 164 commits behind while every one of them published code from the previous day or
two: vajra was 164 commits behind with its pin from that day, and the gate had just gone red on
phishscope at sixteen. The budget was firing on healthy activity, and a tripwire that does that
gets raised until it means nothing.

The budget is now lag in days - the committer date of the tool's head minus the committer date of
the pinned commit - default five, with a per-tool override. The commit count is still printed,
always and in the same line, as a note rather than a tripwire:

    ok      phishscope: pin 88abd5e is 16 commits and 0 days behind origin/main (budget 5 days)

When the budget does fire, the line says which of the two things happened, because they need
different answers: the tool moved on and the pin did not follow, or the pin was made long ago and
nothing has moved since. What the days budget deliberately does not catch is a repo that has not
moved at all while its pin is ancient: if the tool has not changed, the published numbers are
still its numbers, and whether those numbers are still current is the staleness checks' question,
not this one's.


## The record names the figure; the label is for readers

Hit twice on 2026-12-30, in two different checks, on the same shape.

`collect_figure_notes.py` matches a hub row to a record entry by `hub_name`, then by the record's
own `name`, then by value - because a row's label is prose written for a reader ("Probes that
landed (bare model)") and the record's name is what the tool calls it. `docs/svg-claims.json`
records the same thing for the charts, and claiming beaconhunter's "External captures, published
C2 names found" - the hub row's label - was rejected with `which results/figures.json does not
carry`, because the record calls it "External published names found".

The rule: **when a check matches a name across the hub and a tool, the tool's record is the
authority for the name and the hub row's label is prose.** A check that treats the label as an
identifier works until someone edits the label, and then reports a missing figure rather than a
renamed one - the expensive kind of wrong, because it points at the record.

## A commit that moves modes instead of bytes

chainfish, 2027-01-01: it copied its tree into `/workspace`, which does not hold the exec bit, and
its first commit flipped 222 files to 755. The message was one line and said nothing about it; the
diff was enormous. It was caught before the push, reset, the modes restored from HEAD,
`core.fileMode=false` set in that clone, and 15 files committed instead of 222.

Any lane that copies a tree into a filesystem that cannot hold modes has this hazard, and the
failure is invisible in the log. The fix is `git config core.fileMode false` in such a clone, so
git stops reading the filesystem's modes at all.

`scripts/check_mode_churn.py` refuses the commit when the files whose mode moved outnumber the
files whose bytes moved, and prints both counts either way. The ratio is the test rather than a
number, because a real commit that needs an exec bit sets it on one file and changes content on
many. It reads the index against HEAD, so it runs from `push.sh` before the commit and is excluded
from CI, where nothing is staged.

## A mutation case pinned to a value a generator owns is dead and green

chainfish's harness refused a case with "occurs 0 times in README.md and a fault that does not land
exactly once cannot say what it broke". That refusal is the only thing that can tell you a test has
quietly stopped testing anything: the case still runs, still passes, and no longer plants a fault.
Third instance in two days - the first was kavacham's blind-chart case pinned to a byte count that
a re-measure moved, and the second a sentinel in a page a generator rewrites.

So a mutation target must land exactly once or the harness must refuse it, and a target copied out
of a generated artefact is a constant with an expiry date. Where a value is generated, read it from
the artefact and plant the neighbour, as kavacham's blind-chart case now does.

## The copies of the identity guard that are weaker, and why they stay that way tonight

Surveyed 2027-01-01, when this repository's copy was tightened: **twelve repositories carry a copy
that still accepts the GitHub handle `Samrudh2006` with his gmail**, which is the pair `push.sh`
refuses - a clone with `user.name` set to the handle. They are anveshana, beaconhunter, chainfish,
dangle, kapala, keyhawk, loghawk, overmatch, sakshi, shruti, vajra, and ioctrace, whose copy stays
untouched while its lane is writing there.

None of them is red and none of them has shipped a wrong commit, because **`push.sh` is the real
gate and it compares the full `name <email>` on the tip**; the per-repository guards are advisory.
Tightening twelve copies tonight would cost twelve lane interruptions to buy friction relief rather
than safety, so they are fixed opportunistically - when a lane is next in that file for another
reason, it brings the copy up to this one. **That is a plan, not an omission**, and this paragraph
is the record of it.

One copy is worse than weak and is not on that list: **PhishScope's accepts `Samrudh Dwivedula`,
the first two words of his name**, which has never been his name on any commit. That one is a
one-line change for its lane rather than a tightening, and it is being sent there.

## A record has one writer, and it reads the site root from the configuration

Both found on kavacham, 2027-01-01, within an hour of its record gaining a files map - and both were
invisible until something compared the served bytes against the recorded ones.

**A second writer produces a record that looks current and proves nothing.** kavacham's stamp
workflow did not call `scripts/stamp.py`; it inlined its own JSON writer in a heredoc. The map landed
in one commit and the workflow overwrote it in the next: the served `build.json` named `78ca87a`, a
real commit, with **no files at all**. Every field a reader could check was right, and the record
could not answer the one question it exists for. The step now runs the script, and the run URL it used
to add itself is produced there from `GITHUB_RUN_ID`. Two implementations of one record disagree the
moment one of them learns something - the same shape as a guard copied from another repository, and
the same fix: one place writes it, everything else reads it.

**The site root is a fact about the repository, not about its layout.** kavacham publishes from the
repository root and serves `docs/` as a subdirectory; the page draws `docs/*.png` at `/docs/*.png`.
The map was written on the assumption that `docs/` was the root, so six images were recorded at a path
answering 404 while the record called them served. The sweep said `6 of 12` and named each one. Read
the root from the repository's own serving configuration - the patterns in `scripts/served.json`, the
`pages` job, the workflow that publishes - and key the map by the path a reader requests, which is the
path that configuration serves.

The general form, which is now how this fleet decides between the two ways of writing a record: **the
record must describe the bytes actually served, and whether it is committed or written at deploy
follows from that, not from preference.** pramana, kavacham and keyhawk commit theirs because each
page carries a stamped token inside the tree, so a deploy-time write would leave the tree naming one
thing and the site another. soc-suite writes its record at deploy because its generator regenerates
the pages, so a committed record is stale the moment the pages are rebuilt.

## A revert is an outcome, and a script that only runs where it was written is unverified

sakshi, 2027-01-01. Two findings from one lane's performance work, and both are things a green build
cannot show.

**The optimisation was measured at one per cent and reverted.** The lane took the decode phase, tuned
it, measured on the capture it had not tuned against, and got 1 per cent with overlapping spreads. It
shipped the revert rather than the change. A fleet that only records its landings will read "no
change" as "not tried", and the next lane will spend the same evening rediscovering that the fast path
buys nothing on this corpus. So the record keeps the measurement and the decision: the number, the
capture it was measured on, and the fact that it was reverted rather than shipped.

**The landed script could not run from a bare checkout.** The atomic writer lived in `scripts/` and
`scripts/` was not on `sys.path`, so it worked in the author's shell and failed for anyone who ran the
script the way a stranger would. This is the same defect as a guard verified only where it was
written: the environment that proved it was not the environment that runs it. Run the entry point from
a clean checkout, with the working directory somewhere else, before calling a script landed.

The corrected measurement also settled which phase is largest, and it was not the one the first
version named: timing `for pkt in read_capture(...): decode.decode(...)` counts the file I/O inside
the decoder and then subtracts it again from the residual, so decoding read as 47-58 per cent of a
scan. With the packets read once into a list, the split is read 16-21, decode 27-32, handle 47-57,
report 2-6 per cent - **protocol handling is the largest phase**. The document's first bullet now
names it by reading the table rather than asserting a phase, so the sentence cannot outlive the
numbers.

## A measurement is only comparable to another measurement on the same machine

sakshi, 2027-01-01. The IPv4 formatting change moved a scan from 431.3 to 410.4 ms on the capture it
was tuned against, and 488.0 to 469.9 on the one it was not - a real win, reported with both captures
and the spread rather than one number. `docs/PERFORMANCE.md` quotes the older, slower times, so the
page is one build behind.

It stayed behind. Re-running the profiler here produced **515.0 and 578.4 ms**, because this box is an
AMD EPYC 9654 and the published table was measured on a 9655P - about 20 per cent slower on the same
code. A refreshed number from a different machine is not a fresher version of the old one; it is a
different measurement wearing the same row, and the row's only value is that a reader can compare it
to their own run. **A figure that waits is better than a figure that lies about its machine.**

So the page now states the machine and the date together - `measured_at`, written in UTC when the
script measures, because a local date is the runner's and not the measurement's - and a render-only
path (`bench/profile_phases.py --from-json`) exists so a wording fix can land without pretending to
have re-measured. A record that carries the CPU is what makes comparability checkable; a record that
carries a number alone invites exactly the substitution this note refuses.

## A generated artefact travels with the change that makes it stale

loghawk, 2027-01-01. The MISP export landed as one commit: `export.py`, the tests, the CLI and the CI
step. `engine-bundle.json` is generated from the engine sources the page fetches, and `export.py` is
one of them, so the bundle no longer matched the code it was built from - `test_engine_bundle` failed
on the new commit and passed on the one before it. The bundle was missing from the landing, not wrong
in it.

This is the same shape as a record naming a commit that does not contain the new bytes: a derived file
describes something, the something changed, and the description stayed. **The rule: any landing that
touches a file a generated artefact is built from regenerates that artefact in the same landing.** Run
the generator, never hand-edit its output, and let the artefact's own test decide whether it is current
- it caught this one before CI did, in a clone at the real remote rather than in the workspace the
change was written in.

The companion case, from the same evening: dastavej's lane found it already had the reader check it
was about to copy in from overmatch, because it looked at the diff before writing the file. Copying
over an existing guard would have produced a second one that agreed with the first until one of them
learned something - the one-writer rule in a different costume.

## The second half: the record must name the commit that carries the bytes

dastavej, 2027-01-01, an hour after the rule above was written. A landing restamped `index.html` and
regenerated `build.json` in the same commit - the artefact travelled with the change, which is the
first half. The record still named the commit *before* the restamp, because that is what it had named
when it was written, and `check_build_record.py` refused: *"index.html is not the file commit c38b829
carries"*.

**A record describes the bytes of the commit it names.** Regenerating the artefact is only half the
job; the record has to be regenerated *after* the change that moves the bytes, and it names that
commit, not the one the previous record named. Writing it in the same commit as the change produces a
record that is stale the moment it lands - which is why the pattern in this fleet is a change commit
followed by a record commit, and why a record written before its own commit is a record of the wrong
thing.

The trap is that it is invisible locally in exactly the way the first half is not: the artefact is
regenerated and every guard that reads the working tree is green. Only a guard that compares the tree
against the *named commit* sees it, and that guard needs the history to see it at all - the same
shallow-clone hazard from the other side.
