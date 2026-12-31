# Rules for check scripts

Five rules, each one written by a defect found on 2026-12-31 across soc-suite, keyhawk, sakshi and dastavej. They live here rather than in a message history because every one of them was relearned at least once that evening.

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
