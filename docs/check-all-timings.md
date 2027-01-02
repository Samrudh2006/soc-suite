# What a gate costs here, what that decides, and what a green is worth

This document is the fleet reference for how the gate behaves and how to operate it, not only for what a
run costs. The name is narrower than the contents and stays that way: fourteen repositories point at this
file, and a second canonical document would be worse than a slightly broad title.

Measured 2027-01-02 on the fleet box (Linux, python 3.10), one repository at a time, sequentially, each run
in a real checkout after `git fetch` + `git reset --hard`, with the elapsed time around the run alone. The
command was each repository's own `python3 scripts/check_all.py` with no arguments - the full gate.

Two kinds of run, and the difference matters:

- **Finished** - the number is a duration, and `rc` is what the gate said.
- **Killed at the call cap** - the number is not a duration. It is the measurement that the run exceeded the
  window a lane works in, and it is written as ">108 s (did not finish)". The distinction decides the fix: a
  repository that needs 130 s needs work on its guards, one that cannot be timed here at all is the same
  conclusion by another route.

| repository | full gate | result |
| --- | --- | --- |
| shruti | 9 s | finished, rc=0 |
| overmatch | 11 s | finished, rc=1 (one unit test red locally, named below) |
| anveshana | 11 s | finished, rc=0 |
| pramana | 26 s | finished, rc=0 |
| chainfish | 36 s | finished, rc=0 |
| kapala | 40 s | finished, rc=0 |
| dastavej | 49 s | finished, rc=0 |
| PhishScope | 66 s | finished, rc=1 (missing local dependency: cyclonedx-python-lib) |
| sakshi | >100 s | did not finish at the call cap |
| loghawk | did not finish | did not finish at the call cap |
| vajra | 168 s | finished, rc=1 (missing local dependency: brotli) |
| ioctrace | >108 s | did not finish at the call cap |
| beaconhunter | >108 s | did not finish at the call cap |
| keyhawk | 244 s | finished, rc=0 |
| dangle | >108 s | did not finish at the call cap |

## What this decides

**The gate can be run locally.** Every repository that has been given a window with no call cap has
finished - vajra in 168 s, keyhawk in 244 s. The obstacle was the call window, not the work. So the rule is:

- run the full gate as a background job writing to its own log file, and read the log;
- the local claim is "the gate ran, rc and log here", never "local green" without the rc;
- the matrix at the pushed sha is still the verdict for a landing.

A smoke set is only for a repository whose background run genuinely cannot finish. Where one exists it is
called a smoke set in that repository's docs, it says what it omits, and nobody calls it the gate.

**A gate that finishes with rc=1 has a reason, and the reason is not the timings.** Both finished reds here
are missing instruments, not faults: PhishScope's `cyclonedx-python-lib` and vajra's `brotli`. Installing
brotli turned vajra's `check_font_coverage` green, so the guard was never red - it could not look.

## A guard whose instrument is missing is cannot-decide, not red

The outcome the harnesses are missing: a guard that cannot look returns 3, and is printed as cannot-decide
with the missing name, in its own list - neither the red list nor the green list. If a guard cannot say why
it failed, that is also 3: an unattributed failure is not a red. The only red is a guard that looked and
found the fault.

Until that lands, an "unverified: No module named ..." line is a dependency to install, not a fault to
chase.

**The landing rule, implemented in `scripts/land.py` on 2027-01-02:** a gate that returns 3 permits the
push, and the report names every guard that could not be decided. A run that returned 3 is never called
green - the matrix at the pushed sha is the verdict for what the gate could not decide. A `FAIL` still
blocks. A line this gate cannot read a guard's name from still refuses. Before that change the gate blocked
on both verbs, so a box without an optional dependency could not land anything and the only way through was
a standing waiver in `land_skip.json` - which is how a missing module turns into a permanent exception.

## The harness itself is nine divergent copies and seven absences

`scripts/check_guards_fail.py` exists in nine repositories and no two are the same file: anveshana 521
lines, beaconhunter 1074, chainfish 481, dastavej 958, ioctrace 1689, kavacham 370, keyhawk 480, sakshi
1210, vajra 224. Seven gate repositories have none at all: PhishScope, dangle, kapala, loghawk, overmatch,
pramana, shruti.

Two halves get called the same thing and they are separate:

- **The runner's outcome model** - red, cannot-decide, green, with the undecided guards named and excluded
  from the counts, and "not swept" as a declared, ceilinged exclusion. **dangle's `check_all.py` is the
  reference**: it prints "cannot decide: 1 guard(s) ran without the instrument they need (...); the counts
  above exclude them", then "48 passed, 0 failed, 1 could not decide, 1 not swept", and exits 3. Its
  not-swept entries carry a reason and are capped by constants (`MAX_EXEMPT` and one per category), so a
  guard cannot drop out of a sweep without somebody raising a number on purpose.
- **The fault harness** - plants a fault per guard and proves the guard fires. Nine divergent copies and
  seven repositories with none; the inventory is above.

Which repositories have which half, measured 2027-01-02: the runner model exists in dangle (reference),
ioctrace and beaconhunter (their harnesses mention cannot-decide 21 and 8 times), and is absent from
chainfish, kavacham, keyhawk, sakshi and vajra. Lifting the model from dangle is cheaper than designing one;
the harness then only has to report its three outcomes into it.

**Those seven have no fault cases, so their guards have never been observed failing. Their green is a claim
about a run, not about a guard.** That is not a documentation gap; it is the fleet rule unproven in seven
places, and the first cases for those repositories belong in the same queue as the migration rather than
behind it - one real fault per guard, the one that would matter most if it were broken.

The shape to build is the one push.sh took: a canonical harness, in-tree copies, a hash guard comparing each
copy to the canonical, and the counts printed by the guard rather than discovered by a person. A repository
that cannot take the canonical is a declared exception with a reason, listed. Two conditions on the
migration: no migration may reduce the number of fault cases in a repository (count before and after, and a
case the new format cannot express is a gap in the format), and the format is proved on ioctrace - the 1689
line one, where the awkward cases are - before the rest move.

## Scheduled: a guard that renders the page and reads the build line

Three times in two days a page has read `build.json` with a field the writer does not write, and every
file-level check passed while the line rendered blank. bhaaram is the clearest: its page fills the build
line from `build.json` at load, so a static fetch of `index.html` shows "build record loading", and a hash of
the HTML proves the bytes and says nothing about the sentence.

The guard has to render the page, read the line out of the DOM, and assert that every field the page reads
exists in the served `build.json`. Hashing the HTML cannot do it.

## One thing not to misread in a record

`build.json` names the commit *before* the one that contains it, because a file cannot name the commit that
contains it - its own note field says so. bhaaram's served record names a34264c while the landing is 81b0b81.
That is the shape working, not a stale deploy.

## Operating the gate: sequencing, and healing a repository

Two procedures that are about when a fact is true rather than about a property of the code. They live here,
not in the guard rules, because neither is something a guard can assert.

**Asset first, reference second.** A document that references a file the deploy does not have yet is a 404 in
the window between the push and the deploy, and the served-file guard reads every document reference, so the
red lands on the push that added the reference rather than on the file. Measured on 2027-01-02 in loghawk:
`hero-field.js` answered 404 for 50 seconds after its own push, then 200. So the order is two pushes - the
asset first, the reference after its deploy. The same class as a served page read through a cache: both are
about when a fact is true rather than whether it is, and both are answered by measuring the served bytes
rather than by assuming the push was the deploy.

**Healing a corrupt object store.** If a git operation fails with `loose object <sha> is corrupt`, delete that
object file under `.git/objects` and run `git fsck`. If fsck then reports a missing tree, heal it by copying a
fresh `git clone --bare https://github.com/Samrudh2006/<repo>` pack and idx into `.git/objects/pack`, then run
`git fsck` again and require it clean before committing. Never commit on the assumption that the heal worked:
a repository that commits over a half-healed object store looks fine until someone clones it.

## Changing a figure: the order, and what each step is for

A figure lives in four places at once - the tool's record, figures.json, the hub row, and the note
beside it - and the steps below are in the only order that keeps them in step. Each was learned by
getting it wrong on 2027-01-02:

1. **Set the value from the pinned copy, never from the tree at HEAD.** The pre-flight compares a
   row against the pinned copy, so a row filled from anywhere else passes the comparison and lands
   wrong. Two chainfish figures were re-derived from HEAD and one of them was published mixed.
2. **`sync_figures.py --write`** rewrites the hub row and the JSON-LD from figures.json.
3. **`collect_figure_notes.py`** copies each figure's note verbatim out of the tool's record. It has
   to run after the value changes: the note carries the same number, and a page whose value moved
   while its note did not fails check_page with "the page states X and figures.json does not
   produce it" while figures.json is already correct.
4. **`build_docs.py`, `build_reports.py`, `build_coverage.py`** - any page that renders the figure.
5. **`build_proofs.py --write`, after the block is committed.** See below.
6. **The checks**: check_page, check_figure_notes, check_figures_against_head, check_pins,
   check_pairs.

Two things about that list that are not obvious:

- **A number stored without the punctuation its source uses will never match.** loghawk's streaming
  figure was stored as 148297 while its record states 148,297, so the comparison failed forever and
  looked like drift rather than formatting.
- **A proof date that depends on a clone is not a date.** build_proofs dates each pin cell from the
  commit that introduced that tool's block in this repository's history, so a landing that moves a
  block IS that commit and the cells can only be correct one landing later. That is why a landing
  which moves a block is followed by a second one that dates the cells, and why build_proofs now
  refuses (exit 3) to date cells while figures.json has uncommitted changes: the commit it would
  name does not exist yet.

## Retracting a claim

A withdrawal is a two-place operation until one writer owns both places. Removing a figure from
figures.json is not enough: the hub row and the tool's own hand-written copy both carry the number,
and a generator that rewrites rows but never removes one leaves a withdrawn claim on the page. The
prune in sync_figures matches a row that carries its note - the first version required the row to
end right after its label and so missed most rows - and facts.html's hand-typed duplicate has to go
in the same change. A hub that can add a figure but not remove one is a hub whose every number is
permanent by accident.

## Two defects written down (2027-01-02)

**The duplicate class turned up live, twice.** Re-deriving beaconhunter's figures from its record
meant editing three places, not one: the JSON-LD value in figures.json, the tool's `probe` list
(`['21 of 22', '0.955', '4 of 15', '0.933']`), and the `bars` entry for the same figure (display
`21 of 22`, value `95.45`). All three restate one number and only the first is compared by the
value checks; the other two are compared by their own checks against the record, so a half-done
re-derivation fails somewhere other than where it was made. That is now the second time in a day -
the first was chainfish's probe list holding "36 of 41" after the figure moved - so treat "one
number, three places" as the normal shape of a figure change and enumerate them before editing.

**A defect in move_pin, introduced by me.** 4aa3128 removed the `modes` dict from move_pin's write
pass and left its use behind, so the next pin move died with `NameError: name 'modes' is not
defined` after it had already written figures.json and the console records. It is fixed, and the
lesson is worth more than the fix: a tool that moves pins is the one place where a crash is not a
safe failure, because it can leave four records disagreeing while reporting an error nobody reads.
The pin-move sequence writes first and checks after, so its own code path needs the same care as
the guards it runs.
