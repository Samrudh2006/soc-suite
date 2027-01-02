<!-- The canonical fleet notes. A project's docs/GUARDS.md carries only the rules specific to that
project; a rule any repository can hit belongs here. This file is the source of truth, and the
working copy the lanes edit is a symlink to it, so there is one file and no copy to drift. Add a
section with a date, the rule, and the incident that produced it: a rule without its incident is a
rule the next lane argues with. -->

# Fleet notes - things that cost a lane a run

## "Too many links" from mkdtemp during a long test night is /tmp exhaustion, not your change

Seen on ioctrace 2 Jan 2027: its suite reported four ERRORs in tests unrelated to the change. The
cause was 6,988 leftover temporary directories in /tmp from a night of test runs. ext4 allows a
bounded number of directory links, and once /tmp reaches it `mkdtemp` fails with
`OSError: [Errno 31] Too many links`. Every test that makes a temp directory then errors, so the
failure looks like a code failure in whatever ran first.

Read it as: the machine is out of /tmp directory entries, not the change.

    ls /tmp | wc -l          # thousands of tmp* entries is the signal
    ls -ld /tmp | awk '{print $2}'   # the link count; the ceiling is tens of thousands
    rm -rf /tmp/tmp*         # safe: these are the harness's own leftovers

Clearing them made the suite green immediately on ioctrace.

Two habits that stop it:
- A harness that makes a temp directory removes it in a `finally`, and a cached copy (a sandbox
  reused across cases) is one directory, not one per case.
- A long night of runs should not leave thousands of directories behind. If a run is killed, the
  `finally` never runs, so the count grows; check it before blaming a red.

## A test that asserts a number should say which rule produced it

Three times on 2 Jan a test encoded the defect it was meant to catch:
- ioctrace's percentile test asserted the old, wrong value.
- sakshi's build-record test asserted a sentence rather than a condition.
- PhishScope's console test pinned a year.

Where an assertion names a figure, name the rule or the file that produced it beside the figure, so
a change to the rule reads as a change rather than as a failure to be silenced.

## A guard that refuses and exits 0 is not a guard

Seen on beaconhunter 2 Jan 2027, in the fix for this very fault class: charts.py's --check printed
"CHART: ... does not match what this script draws" and exited 0, because the file ended in a bare
`main()` instead of `raise SystemExit(main())`. The harness reported "passed with the fault planted".

Two shapes to look for, both mechanical:
- `if __name__ == "__main__": main()` - the return value is discarded, so every refusal exits 0.
- `def main()` with no valued `return` - `SystemExit(main())` then exits 0 even on the refusal path.

A crash is a third verdict, not a refusal: beaconhunter's harness reported "crashed instead of
refusing: NameError: name 'sys' is not defined" for one attempt. A harness that only reads the exit
code cannot tell a crash from a refusal, and both from a pass.

## Guards nobody has seen fail

dangle, loghawk and 13 other repos have a harness that plants a fault and requires the guard to
refuse. kapala (14 guards) and shruti (25 guards) have none, and pramana's four rejection-asserting
checks are partial. A guard that has never been seen to fail is the thing this whole night was about.

## Widened survey: measured numbers a human typed (2027-01-02)

Method: every numeric token with a unit (ms, %, ×, events, bytes, rules, cases, lines, findings)
in page copy outside generated regions, alt text, SVG <text>, README sentences and docstrings.
A token counts as covered when it appears literally in the repo's scripts/, or when the file that
carries it is named in a script (the generator owns it).

Raw pass: 643 typed numbers, 368 with no literal reader. After removing numbers a generator owns:
24, all of them docstrings. The 368 was mostly a false positive of the literal-match test -
a README sentence about a figure the generator publishes is covered by the generator's --check.

The 24 that remain:
- beaconhunter tests/test_dns_zones.py      200 MB   Reverse DNS and mDNS are lookups, not tunnels.
- beaconhunter tests/test_flow_payload.py   34 MB    A payload already read must not change when more packets arrive.
- beaconhunter tests/test_http_name.py      200 MB   A plain-HTTP check-in is named in its Host header, not in a TLS SNI.
- beaconhunter tests/test_benign_protocols.py 200 MB   Periodic-by-design traffic must not be scored as a check-in.
- beaconhunter tests/test_http.py           2.2 MB   Unit tests for the length-prefixed HTTP reader.
- beaconhunter tests/test_rita_vectors.py   450 lines The two RITA subscores, against every one of RITA's own test vectors.
- dastavej     tests/test_ed25519.py        1023 bytes Ed25519 has to match the RFC, not merely round-trip.
- dastavej     tests/test_edge_cases.py     001 findings Edge cases the happy path does not reach: a run that added nothing, an empty
- dastavej     tests/test_edge_cases.py     260 bytes A file whose name cannot survive the sequence prefix is refused, with the reason.
- ioctrace     tests/test_rows_csv_matches_cases.py 12 KB    The committed rows.csv is one line per indicator, and every row agrees with its own case f
- ioctrace     tests/test_case_builds.py    75 cases The replay number says which build collected the files it replays.
- keyhawk      tests/test_keyhawk.py        111 findings A quoted literal after the word "key" is usually a dictionary key.
- loghawk      tests/test_compressed_input.py 29 events A compressed log is read, not parsed as compressed bytes.
- loghawk      tests/test_parse_gaps.py     31
lines A line the parser could not read must be counted, not dropped in silence.
- loghawk      tests/test_explain.py        1 events '1 events add a volume bonus of 0.0' miscounts the noun and describes nothing.
- loghawk      tests/test_engine.py         50,000 events The pre-pass already sniffed each file; the stream must not sniff it again.
- loghawk      tests/test_quantity_phrases.py 64
rules A quantity phrase on the landing page must match the artifact that owns it.
- loghawk      tests/test_syslog_sshd_widening.py 490
events The pam-wrapped sshd line, and the syslog path the auth rules now read.
- pramana      tests/test_pramana.py        108.6 ms The digest names its fields, so a field added to the reader could fall outside the hash.
- pramana      tests/test_pramana.py        2678.4 ms An export of a directory parsed the evidence three times: for the digest, for the line map
- pramana      tests/test_pramana.py        250 findings An export is a machine record another tool reads, and it holds part of the report.
- pramana      tests/test_pramana.py        15,003 lines The text verdict is a reading surface; the report is the record.
- vajra        tests/test_egress_streaming.py 50 MB    A response is copied through, not collected first.
- vajra        tests/test_egress_serve.py   32 MB    The 32 MB cap only applied to chunked bodies: a declared Content-Length of

## loghawk docs/charts/windows-benign.svg - the plan (2027-01-02)

The one hand-drawn picture in the fleet with nothing reading it: 7,958 bytes, hand-authored,
titled "False positives on benign Windows activity", showing per-rule "N alerts / M files"
for LH-WIN-008/007/004/031/005/009 (and the header figure 1,026,289 events over 682 evtx).

The numbers are already in a file: eval/results.json -> suites[] -> name "Windows false
positives (benign corpus)" -> per_rule[] = {rule, title, severity, alerts, files,
events_per_alert}. 114032.111 x 9 = 1,026,289, so the header figure derives from the same
rows. Nothing hand-typed has to survive.

Shape of the fix, following what docs/build_charts.py already does for the other charts:
1. add a render function that builds windows-benign.svg from that suite's per_rule, with the
   title, the per-rule rows and the header figure computed - no literal numbers in the source;
2. wire it into build_charts.py --check (the script already has one) so a stale file is a red;
3. wire the check into loghawk's guard list, then plant a fault in eval/results.json's alerts
   count and require a refusal, which is the case loghawk's harness should carry;
4. the SVG's own text nodes are then generated, which is also what takes them off the
   typed-number survey.

Do NOT hand-edit the SVG: it is the file, the generator owns it, and a hand edit is what the
guard would then refuse.

## Survey method, for the next person

"no literal reader" is not exposure. A guard that recomputes a figure from results/*.json
never contains the number as text, so it reads as unread and is in fact covered. The raw
column (335 of 478) overstates the page column badly: shruti's docs/index.html numbers are
fault-tested by its own harness (7 guards refuse a broken page), kapala's by check_claims,
sakshi's by the report-layout gate, PhishScope's by charts --check. README prose is the
surface with nothing reading it anywhere in the fleet - no harness plants a fault in a
README sentence. Order agreed with main: loghawk 40, soc-suite 30, pramana 30,
beaconhunter 31, dastavej 24, anveshana 22.

## Served-site guards: which route runs each (2027-01-02, end of pass)

Method: for each repo, the scripts that fetch samrudh2006.github.io at runtime, the workflow
job that names them, and whether that job runs after the deploy (needs: deploy, workflow_run,
or a schedule). A guard with no post-deploy route either exits 3 when the site lags or is
reporting a green about the previous deploy - the two states the stale-deploy simulation
(commit a served-file change with an old date in a copy, then run the guard) tells apart.

repo          guard                          push  post  routes
PhishScope    check_served_files.py          YES   NO    ci.yml:live
keyhawk       check_live.py                  YES   NO    live.yml:live
loghawk       check_served_files.py          YES   NO    ci.yml:guards
overmatch     check_live.py                  YES   NO    live.yml:live, ci.yml:live
pramana       check_example_hashes.py        YES   NO    pramana.yml:claims
sakshi        check_live.py                  YES   NO    live.yml:live
vajra         check_deploy_evidence.py       YES   NO    stamp.yml:stamp
vajra         check_live.py                  YES   NO    stamp.yml:stamp
vajra         check_served_paths.py          YES   NO    stamp.yml:stamp
anveshana     check_deployed_assets.py       -     NO    live.yml:live
anveshana     check_served_build.py          -     NO    live.yml:live
beaconhunter  check_route.py                 -     NO    
beaconhunter  measure_cta.py                 -     NO    
beaconhunter  verify_deployed.py             -     NO    
chainfish     check_live.py                  -     NO    
chainfish     check_served_files.py          -     NO    
chainfish     report_live_build.py           -     NO    
dangle        check_live.py                  -     NO    
dastavej      check_served_files.py          -     NO    live.yml:live
dastavej      served_build.py                -     NO    live.yml:live
ioctrace      check_live.py                  -     yes   nightly.yml:full-gate, post-deploy.yml:check-live [after]
ioctrace      check_served_files.py          -     NO    
ioctrace      check_standard.py              -     NO    
kapala        check_claims.py                -     NO    deploy-claims.yml:served
overmatch     check_claims.py                -     NO    
pramana       check_served_build.py          -     NO    live.yml:live
pramana       check_served_files.py          -     NO    live.yml:live
shruti        check_live.py                  -     NO    
soc-suite     check_build_stamp.py           -     NO    
soc-suite     check_live.py                  -     NO    
soc-suite     check_served_records.py        -     NO    figures.yml:figures
soc-suite     sync_figures.py                -     yes   pages.yml:live [after], figures.yml:figures
vajra         measure_click.py               -     NO    live.yml:live
vajra         measure_design.py              -     NO    live.yml:live
vajra         measure_grid.py                -     NO    live.yml:live
vajra         measure_vitals.py              -     NO    live.yml:live
vajra         verify_live_console.py         -     NO    live.yml:live
vajra         verify_live_contrast.py        -     NO    live.yml:live
vajra         verify_live_egress.py          -     NO    live.yml:live
vajra         verify_live_theme.py           -     NO    live.yml:live

Stale-deploy results, simulated one guard at a time:
- PhishScope check_live: catches it (exit 1, cell and both values); in-window now exit 3.
- PhishScope/dastavej check_served_files: pass - they ask whether paths answer 200, now said in the sentence.
- dastavej served_build: catches it (exit 1, both hashes).
- anveshana check_served_build: exit 3, cannot decide.
- anveshana check_deployed_assets, beaconhunter check_route/measure_cta/verify_deployed: pass, correctly scoped.
- vajra measure_*/verify_live_*: run nowhere before this pass; now live.yml nightly.
- Not yet simulated: keyhawk check_live, loghawk check_served_files, overmatch check_live, sakshi check_live,
  vajra check_deploy_evidence/check_live/check_served_paths, chainfish/dangle/ioctrace/shruti/soc-suite rows.

New routes added this pass: vajra live.yml (8), pramana live.yml (2), dastavej live.yml (2),
anveshana live.yml (2). soc-suite check_served_records moved to figures.yml's 01:17 schedule.

Stale-deploy results, second batch (2027-01-02, same method):
- keyhawk check_live: refuses (exit 1, "the served page names 5e9a122, a commit this repository does not [have]").
- loghawk check_served_files: passes - 200s only, same scope as PhishScope's and dastavej's.
- vajra check_live: passes - it compares catalogue.json byte for byte, which the simulation did not touch; scoped to named assets.
- sakshi check_live, overmatch check_live: did not finish inside 40-90s in this sandbox, so unproven rather than green.
Still unproven: vajra check_served_paths, vajra check_deploy_evidence, chainfish/dangle/ioctrace/shruti/soc-suite rows.

## A run list is not the deploy (2027-01-02, main's correction)

ioctrace's served index.html hashed to exactly 1bde363's index.html and moved on both of that
night's pushes, while pages-build-deployment's run list stopped at d424685. The site was current
and the record was stale. There is no Pages workflow in that repo - it is GitHub's own - so there
was nothing to re-run and no path filter to find.

Any guard that decides "is the deploy current" from a deployment record rather than the served
bytes is wrong in both directions: a missing record reads as a stale site, and a record can name a
commit the site is not serving. Deciding from the bytes plus build.json is the fix.

Served-site guards that read a deployment record (api.github.com .../actions, workflow_runs,
pages-build-deployment), as of this pass:
- chainfish check_live.py
- ioctrace check_live.py   (that lane is changing it to decide from the bytes)
- overmatch check_live.py
- shruti check_live.py
shruti's compares the served page's cells as well, so a record that goes stale turns a matching
page into "unverified" rather than a wrong answer - the safer half of the blind spot, not none.

## text: unset makes the worktree disagree with the blob (2027-01-02)

dangle's check_live reported "this checkout has uncommitted changes to docs/engine/verify.py" on
a tree git called clean. The file carries `text: unset`, so the guard compares it as binary and
never normalises line endings; the disk copy and HEAD's blob are not byte-identical on this
platform. Ten of that repository's thirteen served artefacts take that path.
Any guard that compares the worktree with what is served will disagree with git about whether the
tree is clean, and will say so in words that send the reader looking for an edit that is not there.

## 2027-01-02 - a gate may only answer about facts that exist when it runs

The rule, in the words it should be kept in: **a gate may only answer yes or no about facts that
exist when it runs; if the fact is created by the landing itself, the check belongs after the
landing, and its absence before is not a pass.** A local gate that reports green because it could
not look is the same shape as a cannot-decide flattened to a pass.

Measured on beaconhunter at e80409b (2027-01-02): `stamp_build.py --check` compares the published
pages against "the newest published commit". Before the commit that number is the previous head and
agrees with the pages, so the check passes locally and in any pre-commit sweep; it can only be red
once the commit exists, which is why CI caught it and my local run could not. The honest shape is
stamp -> commit -> check at the new head, which is how it was fixed (f465f5c: 3 of 3 page digests
resolve to a blob in this history).

Two known forms to look for, and more will turn up:
- a build stamp or record derived from the head commit (beaconhunter, pramana, chainfish, soc-suite);
- anything that reads a published page, a remote blob or a deployed site to verify what was just
  pushed (the served-files family: chainfish, ioctrace, overmatch, shruti `check_live`).

## 2027-01-02 - a local suite on one interpreter is not the CI matrix

What happened: a change pushed with a green local run on 3.10 was red on 3.11 and 3.12 - a
version-dependent exception raised out of an `html.parser` callback, invisible on the one
interpreter the box runs.

The check: nothing is called landed until the matrix at the pushed sha has been watched and is
green. A run that is still queued or in progress is not a pass, and it is not a red either.

What a report must contain: the sha, and the per-version result for that sha. Where a job is still
running, the report says so and the row stays open until it is read.

## 2027-01-02 - reading a CI failure: the annotation is the channel, and the log depends on the box

The check-runs API is reachable and its annotations usually say only "Process completed with exit
code 1" with no test name, so an annotation alone does not diagnose anything.

The job log is a different question and the answer depends on the box, not on the repository.
The shared-gate lane CAN read it: with `GH_TOKEN` from `/workspace/.secrets/gh_token`,
`gh run view <run-id> --repo Samrudh2006/<repo> --log-failed` returned the failing step's own lines
twice tonight - beaconhunter 53230634775 (the stamp guard's STALE sentence) and soc-suite
53231243575 (all six attempts of the live figure check). A project lane CANNOT: PhishScope checked
its own sandbox and found no `/workspace/.secrets`, no token anywhere within four levels, and
`gh auth status` not logged in - so the job-logs endpoint answers 403 there.

The consequence is the actionable part: for a project lane the check-runs annotation is the only
diagnostic channel that exists. So every workflow in every repo must write a failing step's own
name and assertion into the annotation tail - `--tb=short -rf` on the first pass and a
`--tb=line --maxfail=5` re-run on failure is the shape PhishScope has just landed. A failure that
is only readable in a log is a failure no project lane can diagnose, and a lane that cannot
diagnose rewrites mechanisms on a hunch.

The token stays where it is: never in a workflow file, never copied into another sandbox. It is
read from the environment by whoever holds it.

## 2027-01-02 - a landing can move more than one record guard

sakshi has two record guards over two different fields: `check_build_stamp.py` (the page's stamp and
the commit it names) and `check_build_json.py` (the build record's files map, every served file's
hash). A landing that touches a doc moves the second and not the first, so checking the stamp after
committing reported green while CI went red on `BUILD: GUARDS.md does not match the record`.

The rule is not "check the stamp after committing" - it is **enumerate every record guard the
landing can move, and check all of them**. A guard you did not think of is indistinguishable from a
guard that does not exist. The cheap way to enumerate: grep the repo for `check_*stamp*`,
`check_*record*`, `check_*build*` and the generators they pair with, and run the generator plus its
check for each, after the commit.

Same night, same family, different repo: beaconhunter's `stamp_build.py`, chainfish's
`build_stamp.py` (record lands alone), keyhawk's `build_stamp.py` (stamp travels with its change),
dastavej's `render_guard_facts.py` (a tracked file added moves a rendered count).

## 2027-01-02 - a step's stdout never reaches the annotation; `::error::` does

Tested, not reasoned, on a real failing run (PhishScope's probe): a failing job whose step printed
`pytest --tb=line` output produced three annotations, every one of them reading only "Process
completed with exit code 1". The failure text was in the log and nowhere a lane without a token can
reach - so printing to stdout, which is what almost everyone tries first, is not a channel.

The only workflow command that writes text into the annotation is `::error::`. The shape that works:
run the tests into a file, and on failure re-emit the last lines with `::error::`. That produced
twelve annotations per failing job, including the test path, line, assertion name and the actual
comparison.

Corollary, same mistake one level up: **a fallback that has never been watched fail is not a
fallback.** If a repo adds a channel to explain its failures, the change is not done until something
has failed through it.

## 2027-01-02 - a leak that fills /tmp takes the box down, and takes the lane with it

ioctrace's lane was dead for five wakes running on `mkdir: cannot create directory '/tmp/.tools':
Too many links` - it could not read a tree, let alone land, so the lane that could have fixed the
leak was the lane that could not run. dastavej's archive unpacker, vajra's certificate authority and
ioctrace's suites were each one long run away from killing their own box.

Two things a lane should read into that error:
- `Too many links` on a directory is too many *entries*, not a full disk. Read it as your own test
  output, not as a platform fault.
- the sweep for test temp directories finds **production** temp directories: dastavej's
  `unpack_archive()` and vajra's `CertAuthority` both leaked in real use, not just in CI. Check every
  path that creates a directory, not only the tests.

## 2027-01-02 - atexit does not run on SIGTERM

Python runs `atexit` handlers on a normal exit and on `KeyboardInterrupt`, and **not** on `SIGTERM`,
whose default action ends the process outright. So every cleanup registered with `atexit` is skipped
for a process a test terminates or a service manager stops: vajra's interception authority still left
three work directories per test run after the `atexit` fix went in, because the test calls
`proxy.terminate()`.

The fix that works, and it is not a workaround: install a `SIGTERM` handler that raises
`SystemExit`, so the cleanup runs and the process exits the way a service manager expects.

## 2027-01-02 - a guard is only proved by firing on the real thing

The exit-11 stale-clone refusal in `push.sh` was approved and then, within the hour, refused a real
landing in vajra: a stash/reset was needed because origin had moved while the tree carried work. A
test that constructs the state is good evidence; the same guard stopping a real landing it was not
told about is better. Record which one happened.

## 2027-01-02 - the fleet's defining blind spot: a guard cannot see what a number is attached to

Three instances tonight, one root:

- keyhawk's page carries a hand-written sentence beside a generated comparison table: "9 of 9
  known-real files, against 5 of 9 for each of the three". Re-measured against the current label
  file, all four tools are 5 of 5, and keyhawk is the only one carrying a finding judged not a
  secret. The published sentence claims a recall win the tool's own data refutes.
- keyhawk's README first line said "all six real credentials" after one finding was relabelled; the
  page, the figures table and RESULTS.md were corrected and the first line was not.
- soc-suite's own rows: a figure that exists is not a figure in the right sentence.

**A hand-written claim beside a generated table is unguarded by construction.** Every number in that
prose is produced by a committed file, so a number guard passes - it asks whether a figure exists,
not whether it is the right figure for that sentence. The prose sits outside the generated block, so
no renderer overwrites it, and the drift is invisible until someone recomputes by hand.

The fix is not a better number guard: template the prose from the same computation that renders the
table, so the sentence is built from the numbers rather than quoting them. Where a claim cannot be
templated it needs a named check that recomputes it, or it should not be in prose at all.

Corollary: any repo with prose that quotes numbers is a candidate. The grep is for numbers in
hand-written text beside generated blocks - not for the guard that should have caught them.

## 2027-01-02 - the current state of the push path, so nobody re-derives it

- **soc-suite** owns the canonical file at `tools/push.sh`, and `/workspace/push.sh` is a copy of it
  (restore with `cp tools/push.sh /workspace/push.sh && chmod +x`).
- **Self-landing with a byte-identical copy and a hash guard** (`scripts/push.sh` +
  `scripts/check_push_copy.py`, `land.json` -> `["sh", "scripts/push.sh", "{root}"]`): beaconhunter,
  pramana, vajra.
- **Self-landing with its own script** (no copy needed, already contained): chainfish
  (`scripts/push.sh`), loghawk (`scripts/push.sh`), dastavej (`scripts/commit.sh`, which is its
  landing path and needed its executable bit - it was 100644 and `land.py` runs it directly).
- **Owned by a lane, not this one**: ioctrace.
- No repository points outside its own tree for the push step any more, except soc-suite, which owns
  the canonical file and is the one place it should live.
- `soc-suite`'s `push-copies` workflow reads every copy's recorded literal daily and names the ones
  behind. It is its own workflow on purpose: a shared job can be made required later by accident, and
  then a repository being behind on push.sh would stop the hub publishing.

## 2027-01-02 - two operating facts from the night

- **Reset before editing, not after.** A clone reset to a moved origin after tracked files were
  edited loses those edits and commits only the untracked ones: beaconhunter took four commits
  instead of two for exactly this.
- **A temporary lane has no push route.** The credential is per-sandbox, so a lane created to replace
  a dead one can commit but not push; its work has to come back as a git bundle with the base sha.
  Plan the handoff when the lane is created, not when it asks.

### Correction, 2027-01-02 (ioctrace's lane)

The matrix, the check runs and their annotations are readable **without a token** on these
repositories: ioctrace's lane read all 34 rows at `d00862c` unauthenticated. Only the **job log**
needs one. So a lane without a token is not blind to CI - it can see which job failed and every
annotation on it, and what it cannot see is the step's stdout. That is why the `::error::` work
matters: the annotation is the channel, and a step that only prints to stdout puts its reason
somewhere the lane cannot read.

Also, and this corrected my own inference: "92 call sites against 52" from the ioctrace lane was not
forty unconverted sites in `tests/`. An AST walk says `tests/` is complete in all eight swept repos -
exactly one call each, the run root. The wider figure is a second class (scripts, eval, bench,
verifiers) that nobody has swept yet.

## The diagnostic channel on a failing job: RESOLVED (2027-01-02)

The two observations did not disagree; they were measuring different steps.

**A failing step's own workflow commands are not recorded in the check-run annotation. A succeeding
follow-up step's are.** loghawk saw both in one run: the failing step's `::error::` emission produced
nothing across three runs, and a follow-up `if: failure()` step that exits 0 emitting two marker lines
put both lines in the annotation - five annotations, its markers among them.

The shape that works:

    failing step   -> writes its output to a file it creates at the start of the step
    if: failure()  -> a separate step that re-states the last lines as ::error:: and exits 0

PhishScope's twelve annotations worked for that reason, not because the repository differs. Artifacts
stay as the secondary channel, with `if-no-files-found: warn` so a missing log does not turn one red
into two. The annotation channel is proven; the artifact channel on loghawk has not yet been watched
firing on a real failure, so it is inferred rather than proven.

loghawk's own account of how the mistake was made, which is the transferable part: three observations
of the same wrong shape is a probe that varies the mechanism but not the context.

- **PhishScope, 2027-01-02:** twelve annotations per failing job arrived, each carrying the test name
  and the assertion. Read through the check-runs API on the pushed sha.
- **loghawk, 2027-01-02:** three failing probes on a branch, and the check-run carried only the exit
  code and a Node deprecation notice - no annotation, including after the emission was moved out of a
  subshell. Same repository family, same hour.
- **What worked in both:** an uploaded artifact. The failing loghawk run attached wheel-check-log, and
  downloading it through the API redirect with the token and then the storage host without it gave the
  step's real output. So the artifact is the default channel until the difference is found.

Conditions to name when the two are compared: the runner image, whether the failing step is a plain
step, a container step or a composite action, the shell, and how the annotations were read (check-runs
API vs the run's own log). A "no annotation" observation without those is not evidence either way.

Also from that probe, and this one is settled: `if wheel_check; then ...; fi` disables errexit for the
whole function body, so a deliberately broken probe passed and the run came back green. A fallback
built inside a conditional that silently switches off the shell's failure handling is a fallback that
never fires - and a green that means "the check never ran" is worse than a red.

## A guard with no case is usually a guard that cannot be pointed anywhere (2027-01-02)

Measured in dangle. check_test_temp_root.py landed with no case and the census said so. Writing the
case found the reason there was none: `offenders()` bound its default directory in the signature, so
`offenders()` could only ever read the real tests/ directory and nothing could point the guard at a
tree a case had built. It could report on one repository and nothing else, and no test could make it
refuse.

So: **a guard that cannot be given a failing case is usually a guard that cannot be pointed anywhere.
The fix is to make it pointable, not to declare the exemption.** Read the default at call time
(`directory = TESTS if directory is None else directory`), then plant the faults. Four of the eight
cases written for it fail against the guard as it stood, which is a case finding the fault rather than
agreeing with the guard.

## `git reset --hard` does not remove untracked files, so a rollout can leave the gate counting a guard the repo does not have (2027-01-02)

Measured in keyhawk. A rollout copy of `scripts/check_test_temp_root.py` was staged into the tree and
not committed; the next `git reset --hard origin/main` kept it, and the runner enumerated 51 guards
against documents that said 50. The resulting red reads as a repository fault and is really a dirty
tree - and it was mine, not the lane's.

Before reading any guard-count red: `git status --porcelain` in the clone. A rollout that stages a
guard stages its case and its declarations in the same commit, or it stages nothing.

## keyhawk's build stamp needs two passes, and its history shows it (2027-01-02)

`python3 scripts/build_stamp.py` writes the build meta into docs/index.html and hashes the page into
docs/build.json in one run, so the hash it records is of the page before that write. `build_stamp.py
--check` then says "docs/index.html is not the byte the record names". A second run records the page
the first run wrote, and --check is green. That is why keyhawk's history carries consecutive commits
both titled "build stamp", and it is why a landing that edits any served file (GUARDS.md, README, a
script under docs/) is not finished until the stamp has run twice and been committed once.

Order for a keyhawk landing: the change, then `build_stamp.py` twice, then one record commit touching
docs/build.json and docs/index.html. The guard recognises that commit by what it changes, not by its
subject.

## Announce before ANY commit into a repo with a live lane, not just a sweep (2027-01-02)

Cost, measured: beaconhunter's lane was mid-gate when c5b4663 ("check_guards_fail: a case for
check_push_copy") landed. The lane had to abort a rebase; the conflict was in docs/index.html,
docs/facts.html and docs/demo/index.html - three generated pages both of us had re-stamped. One lost
run, and the pages re-derived from source next window.

A sweep is the easy case because it is planned. The one that collides is the unplanned re-touch: a
follow-up, a case for a guard landed earlier, a record commit, a one-line fix. Before any commit into a
repo with a lane, send main one line naming the repo and what is landing, and let main tell the lane to
hold. Waiting costs one window; colliding costs a lost run and a hand resolution on generated files.

## A generated page has no merge semantics: regenerate, never hand-merge (2027-01-02)

The only correct resolution of a conflict in a generated page is to regenerate it from source. A
hand-merged stamped page carries a stamp naming a commit that is not in history, and nothing catches it
until a reader does - the guard compares the page to the record, and both were hand-edited together.

## keyhawk's stamp should be one pass, and the re-read has to be the last read (2027-01-02, queued)

build_stamp.py hashes every tracked file under docs/ and writes docs/build.json from that same read,
which is why the page hash is of the page before the meta is written and why --check needs a second run.
The fix: write the meta into docs/index.html first, re-read the finished page, record from the re-read.
The meta tag holds the commit, not the hash, so there is no chicken-and-egg - the order was self-imposed.

Constraint to keep in the code and say out loud in a comment: the re-read must be the last read before
the record is written. If anything writes to those pages between the meta and the record, the single
pass quietly records a page that is not the one that ships.

## check_all against the cap: measure first, subset only where the number says so (2027-01-02, queued)

Order from main, and the reason for it: a subset nobody needs is maintenance, and a fast subset nobody
documents is a subset whose gaps are invisible.

1. Time each repo's `check_all.py` once on this box and write the number down with its date and the box.
2. Over the cap -> that repo gets a subset in whatever shape already exists there (--profile, a batched
   sweep, or, for the four with nothing, a subset designed rather than retrofitted).
3. Under the cap -> nothing but the measured time recorded. A repo that is fast today and slow later is
   one re-measure from being noticed.
4. Repos that already have --profile need only the doc line naming what the profile omits.

A run killed at the call cap is not a timing, it is a floor: record it as ">112 s, killed at the cap".
That is enough to answer the only question being asked (over or under) and it is honest about what was
measured. The number goes in the repo's guards doc, not in a message - a timing without its machine is
not a measurement anyone can compare against.

## A full-profile run in a linked worktree is not equivalent to a run in the tree (2027-01-02)

Measured in keyhawk: the full ci profile in a worktree produced three failures that do not reproduce in
CI - check_readme_row_numbers stale, check_index_matches_head failing on an unmutated copy, check_staged
seeing README.md differ from the index. A guard rewrites a README row while the run is going, so later
guards read a file an earlier one changed. In a normal checkout that repair leaves the tree matching the
index; in a linked worktree it does not.

So: a worktree is fine for reading a sha and for running one guard, and it is not equivalent for a full
run. A green from a worktree full run is not trustworthy either - it can be green for the same reason it
can be red. The full profile belongs somewhere the tree is the tree, and the matrix is the only thing
that settles a landing.

## A sweep that writes a record it also hashes is stale by construction, on every landing (2027-01-02)

dangle: the sweep writes the test count into bench/results/runner.json after the records hash has been
computed, so the record is stale on every landing and the landing refuses - once per landing, forever.
A lane pushing every twenty minutes means the sweep almost never finishes before HEAD moves, and the
lane spends the night in sweep, refuse, regenerate, sweep. I hit the same thing from the other side and
"fixed" the record twice before reading the order in check_all.py.

The order that works: compute the count, write the record, then take the hash. With a case that hashes
twice around a rewrite, so the ordering is proved rather than assumed. Check this wherever a sweep
writes a record it also hashes; a repo with a slower sweep is blocked harder.

## `git add -A` skips files whose bytes changed on these boxes - a stat-cache symptom, not a repo fault (2027-01-02)

From ioctrace's lane: the filesystem's stat cache makes `git add -A` silently skip a file whose bytes
changed, so check_staged refuses a tree that is actually staged. The fix is the one check_staged's own
docstring gives - touch the tracked files, then add. It cost that lane two refusals.

So "check_staged says my changes are not staged" reads as the change did not save, and it is a stat-cache
symptom first. Add explicit paths, or touch then add.

## Report a killed run as what it is, not as a time (2027-01-02)

Three different facts, three different fixes:
- finished in N seconds -> a measurement;
- killed at the cap (>112 s here) -> "exceeds the window, did not finish", which needs a subset;
- killed by a batch budget of its own -> neither of the above, and needs nothing.
"Takes 100 seconds" for a run that was killed is a number nobody can act on, and it hides which of the
three it was.

## The stat cache making git and the harness disagree: one root, three appearances (2027-01-02)

`core.checkStat=false` on these boxes. A file rewritten to the same size in the same second keeps the
stat data the index remembers, so `git add` leaves the old blob in the index while `git status` calls
the tree clean. Three different-looking bugs in one night, all this:

1. **`git add -A` skips a file whose bytes changed** (ioctrace's lane) - check_staged refuses a tree that
   is actually staged. Symptom reads as "my change did not save".
2. **A staged record the landing then rewrites** (PhishScope's land.py) - "docs/build.json is staged with
   X but the working tree now holds Y", while `git ls-files` in the same run prints the new blob. Retried
   identically forever.
3. **A sweep writing a record it also hashes** (dangle) - the record is stale on every landing, once per
   landing, and the lane loops sweep, refuse, regenerate, sweep.

The repair, in every case, is to pin the bytes: `git hash-object -w -- <path>` then
`git update-index --cacheinfo <mode>,<blob>,<path>`, or touch the tracked files before `git add`. Audit
of the landing paths on 2027-01-02:

- dastavej `scripts/land.py` already pins every listed path this way, with the comment explaining it.
- PhishScope has `stage_record()` and `repair_index()`; `repair_index()` is called before the gate, and
  its check_staged after staging is the one the lane is fixing.
- shruti `scripts/land.py` runs `git add -A` then `check_staged.py --intends-all` with no pin - the
  exact shape that fails.
- dangle `scripts/land.py` runs `check_staged.py --intends <explicit list>` after staging; no pin in the
  landing path.
- anveshana, beaconhunter, chainfish, ioctrace, loghawk, pramana, vajra do not call check_staged from
  land.py at all, so the question there is what their staging path does instead.
- kapala, kavacham, keyhawk, overmatch have no land.py (keyhawk lands through push.sh).

A case is owed wherever the fix goes in: `core.checkStat=false`, a file rewritten to the same size in the
same second, and the landing must still see the new blob. It is invisible until a lane is blocked at the
end of a run, which is the worst time to find it.

## push.sh detects the stat-cache skip and does not repair it - that is the shared path's gap (2027-01-02)

Answering the nine repos: their scripts/land.py does not stage at all (anveshana's reads
`git diff --cached` and refuses when nothing is staged; beaconhunter, chainfish, ioctrace, loghawk,
pramana and vajra have no `git add` in land.py). The staging happens in the caller - which, for every
repo I land in, is /workspace/push.sh.

push.sh runs `scripts/check_staged.py --intends-all` when a commit exists (line 305), and then compares
`git hash-object` of the working file against the index (lines 324, 371) and prints "Re-stage them
(touch first, then git add) and run push.sh again". So it detects the skip and hands the repair back to
a person, on every landing, in every repo that lands through it.

The fix belongs in push.sh, in the shape shruti's land.py now uses: after staging, pin every tracked
path whose disk bytes differ from its index blob (`hash-object -w` + `update-index --cacheinfo`), then
run check_staged. Consequences to plan for: push.sh is canonical in soc-suite `tools/push.sh` with a
hash guard over every in-tree copy (sha256 34a3020c...), so the change is one edit, one hash refresh in
each repo that carries a copy, and the guard must be run to prove the copies agree.

## A filename is not an identity: a copy is only a copy if the contract matches (2027-01-02)

Five repos track a scripts/push.sh. Three are copies of soc-suite's canonical - beaconhunter, pramana,
vajra - each carrying a check_push_copy.py whose CANONICAL_SHA256 literal names it and whose call shape
is (repo, message, paths). Two are bespoke scripts that share the filename:

- loghawk: repository root as $1, token from $GITHUB_TOKEN_FILE, exit 3 when either is missing, body is
  one exec, called from its land.py with that contract. No check_push_copy.py anywhere in the repo.
- chainfish: optional branch and nothing else, called from land.py with no arguments. Its land.py comment
  records the incident where appending the message turned it into an invalid refspec.

I replaced chainfish's with the canonical on the filename alone and had to restore it (ef4a407). So: read
the contract before calling something a copy, and let a guard with the literal be the thing that proves
it - a repo without check_push_copy.py has no copy to keep current, whatever its files are called.
report_push_copies enumerates repos with check_push_copy.py, which is exactly the right definition.

## loghawk's shape is better than a pin: compare the disk, do not repair the index (2027-01-02, to read)

loghawk's check_staged compares `git hash-object` of the working tree against HEAD instead of trusting
the index, and its commit.sh repairs the index. A guard that asks the disk survives anything else
rewriting the index; a repair fixes the index after the fact and assumes nothing else moves it. That is
the open question in PhishScope's land.py right now. Read loghawk's pair properly before changing the
canonical: if the comparison shape holds, the canonical should compare first and pin only where an index
write is genuinely needed.

## A red can name the wrong thing: the trailer guard caught my push path while the swapped script was invisible (2027-01-02)

chainfish, ee37f00: I had replaced its bespoke scripts/push.sh with the canonical and pushed the revert
with /workspace/push.sh instead of scripts/commit.sh. CI went red on `check_commit_identity` - "does not
carry 'Committed-by: script'" - and green on the revert, which used commit.sh. So the red was about a
trailer and the swapped landing script was never tested. A lane reading that red would fix the trailer
and keep the wrong program.

The contract test that closes this: run the script in its own modes with no credential, assert the
credential refusal comes first and names GIT_ASKPASS, assert no "No such file or directory" (what the
canonical says when handed `--check` as a repo path), and read land.json to refuse a push command that
interpolates {message} or {paths}. Three cases, and the first two fail against the canonical.

## A harness that copies the lane's dirty files into a throwaway copy must re-stage them (2027-01-02)

chainfish's check_guards_fail copies the tree, then copies the lane's uncommitted files over it - bytes
only, never the index. The copy's index still holds the pre-landing blobs, so check_staged refused a copy
that was byte-identical to the tree: "2 of 248 tracked file(s) differ from the index", reported as a guard
that could not be proved. Fourth appearance of the stat-cache root tonight, this time inside the harness
that exists to prove guards can fail.

Fix: after copying each dirty path, pin the copy's index (`hash-object -w` + `update-index --cacheinfo`).
Any harness that materialises a tree from a working copy needs the same step, or it will report a
correct guard as unprovable the first time a landing adds a file.

## Queued with a reason (2027-01-02, carried across wakes)

- **chainfish's parked contract patch** (/downloads/chainfish-push-contract-pending.patch): the gate is
  red on `build_stamp.py`'s planted-fault case - it passes with the fault planted, so it is not proved.
  Prove it or find the real reason it cannot fail on that fault. Do not lower the floor from 59 to 58.
  The harness pin for dirty paths is part of that patch and belongs in the setup step permanently: a
  harness that copies a dirty tree must make the copy's index match the copy, or every index-reading
  guard inside it lies.
- **the canonical's shape**: read loghawk's commit.sh in full before changing tools/push.sh. Its
  check_staged compares hash-object of the working tree against HEAD, so the guard asks the disk and the
  index repair is a second belt; take that shape and keep the pin only where an index write is needed.
- **contract tests per repo** for the push command's argument shape: chainfish done (parked), loghawk
  next (root as $1, exit 3 without a token), then the three canonical copies (message and paths).

## A mid-landing allowance must name the files it excuses (2027-01-02)

chainfish's build_stamp skipped its whole comparison when any file was uncommitted, so that the gate could
run on the change commit. Measured: one untracked test file in the tree made a page that had been edited
AND committed read as "stale by design" and the guard exited 0 - a check passing because of what sat under
it, and the harness's planted fault for that guard reported "passed with its fault planted" for the right
reason.

The shape that works: the allowance covers only the files about to land, and a difference from the named
commit that no uncommitted change explains is a fault mid-landing too. Any guard with an "a landing is in
progress, so skip" branch needs that branch narrowed the same way; `bool(pending)` is never the condition.

## `update-index --really-refresh` before `git add`, not instead of the pin (2027-01-02)

Measured in a scratch repo with the stat-cache skip reproduced: --really-refresh leaves the index blob
unchanged and exits 1 (it found a path needing update - the normal case, not a failure), but it marks the
file as modified, so the next `git add` stages it. So the cheap repair is refresh-then-add; the pin stays
for a blob that genuinely differs from the disk after the add. A refresh alone fixes nothing, and its exit
status must never be read as a refusal.

## "unable to read sha1 file of X" right after a pull is a race, not a fault (2027-01-02)

beaconhunter's first gate run after a pull failed in check_guards_fail with "unable to read sha1 file of
scripts/check_push_copy.py": the harness was checking out a previous commit in its throwaway copy while
the pull had just rewritten the object that commit references. The guard passed standalone immediately and
the second full gate was green with no change to the tree.

The answer to that message is re-run the gate, not repair the tree. A harness that materialises a tree
from git objects should say so itself - it can tell that a checkout failed against an object the fetch
just replaced - rather than leaving a lane to work it out from a sha1 error.

## A cross-platform test of a shell script: check the interpreter exists before asserting on it (2027-01-02)

Two reds in a row on the same test, and the second was hiding behind the first. Windows bash returns
UTF-16, so the first red was encoding; decoding it revealed "Windows Subsystem for Linux has no installed
distributions" - on windows-latest `bash` resolves to WSL with nothing installed, so a bash script cannot
run there at all. A case there tests the absence of bash.

So: capture bytes and decode by what they are (UTF-16 when they carry NULs, UTF-8 otherwise), and skip
with the observed message when the interpreter itself is missing. A named skip is honest; a quiet pass is
not, and neither is asserting on WSL's error text.

## Cross-platform reds on your own tests: fix the pattern everywhere it exists (2027-01-02)

Both times, the fix went into every repo carrying the same test file before those matrices reached the
same red - beaconhunter and pramana got the decode and the skip the same window vajra did. A lesson fixed
only where it was found is a lesson that arrives three more times tonight.

## A gate that finishes and still says no: the missing dependency, not the fault (2027-01-02)

vajra's full gate ran to completion in 168 s with no call cap and exited 1. The red is check_guards_fail
reporting check_font_coverage.py "already red on an unmodified copy: unverified: No module named brotli" -
a missing local dependency, the same shape as PhishScope's cyclonedx-python-lib. So the gate CAN finish on
this box; the obstacle was the call window. 168 s is the number to bring down, and the rc=1 is a
dependency to install or declare, not a fault and not a timeout.

Rule: when a gate finishes with a red, read the line before deciding it is the work. "No module named X"
is an environment gap and belongs in that repo's docs so the next lane does not chase it.

## check_guards_fail is nine divergent copies, not one harness (2027-01-02)

Inventory, by sha256 and line count: anveshana 3d853936 (521), beaconhunter 910ea8df (1074), chainfish
3df41ed7 (481), dastavej 971cfa15 (958), ioctrace 3bf6198c (1689), kavacham fe177f51 (370), keyhawk
34d34028 (480), sakshi 40c09d93 (1210), vajra ee65df2f (224). Seven gate repos have none at all:
PhishScope, dangle, kapala, loghawk, overmatch, pramana, shruti.

So a fix in one copy moves the problem to the next repo, exactly as push.sh did. The shape that worked
there: one canonical file in soc-suite, in-tree copies, a hash guard comparing each copy to the canonical,
and the count of copies printed by the guard rather than discovered by a person. A repo that genuinely
cannot take the canonical is a declared exception with a reason, listed, not a silent divergence.

Before any of that, the outcome the harness is missing: a guard whose instrument is missing returns 3 and
is printed as cannot-decide with the missing name, in its own list - neither red nor green. If the guard
cannot say why it failed, that is also 3: an unattributed failure is not a red. Only a guard that looked
and found the fault is red.

## Three outcomes, and the two halves that get confused (2027-01-02)

- **The runner's outcome model** - red, cannot-decide, green, with the undecided guards named and excluded
  from the counts, and "not swept" as a declared, ceilinged exclusion. dangle's check_all.py is the
  reference: "cannot decide: 1 guard(s) ran without the instrument they need (...); the counts above
  exclude them", then "48 passed, 0 failed, 1 could not decide, 1 not swept", exit 3.
- **The fault harness** - plants a fault per guard and proves the guard fires. Nine divergent copies
  (anveshana 521, beaconhunter 1074, chainfish 481, dastavej 958, ioctrace 1689, kavacham 370, keyhawk 480,
  sakshi 1210, vajra 224 lines) and seven repos with none.

Both are called "the guards" and that is why they get confused. Lifting the model from dangle is cheaper
than designing one; the harness then only has to report its three outcomes into it.

Landing rule to implement (not yet in land.py): exit 3 permits the push, the report names what could not be
decided, and the word green never appears for a run that returned 3. Today soc-suite's land.py blocks on
`cannot decide` lines unless the guard is deferred in land_skip.json, which is the opposite.

## Jekyll does not publish a path segment starting with an underscore (2027-01-02)

bhaaram shipped results/index/_meta.json: tree right, push faithful, served hashes matched the record, and
the site answered 404 for a path that exists in the commit. GitHub Pages runs Jekyll, and Jekyll excludes
every path whose segment starts with `_`. The fix renames the paths, adds `.nojekyll`, and adds a guard that
fails on any tracked path with an underscore-leading segment.

Sweep 2027-01-02: nine repos have `.nojekyll`; seven do not - anveshana, dangle, kapala, kavacham, keyhawk,
overmatch, shruti. Of those, three carry served underscore paths and are already 404 for a reader: keyhawk
(docs/engine/__init__.py, docs/engine/__main__.py), dangle (docs/engine/__init__.py), shruti
(scripts/_edit_console.py). The other four have no underscore path, so it is a latent risk there.

## The cannot-decide sweep: measure it with PATH, enumerate from the runner (2027-01-02)

Recipe: make a directory, symlink python3, sh, bash and the coreutils into it, run each guard with PATH
pointed at it, read the exit code. 1 is the fault (the guard reported a failure it never looked for), 3 is
correct. Works for git, jq, node, gitleaks - anything a guard shells out to. keyhawk measured twelve of
twelve guards returning 1 with git off PATH, including build_stamp.py.

Two traps: enumerate from the runner's own list of guards, not from `scripts/check_*.py` (the glob missed
build_stamp.py, which the runner runs), and do not make a bench runner return 3 - a scanner missing from a
measurement runner is a run that cannot be made, not a red build.

## .nojekyll: the file matters only through the deployment mechanism (2027-01-02)

Three facts, and only one combination breaks:

1. **Where the site is published from** - root or /docs (`gh api /repos/OWNER/REPO/pages --jq .source.path`).
   The control file must sit there; a root .nojekyll in a repo publishing /docs changes nothing and looks
   like a fix (shruti, corrected at ddec29b).
2. **How it deploys** - the legacy branch builder runs Jekyll; a Pages workflow does not, so the underscore
   rule never applies (dangle serves engine/__init__.py 200 with no file at all; anveshana proved the
   mechanism by serving /.nojekyll itself, 404 before and 200 after, with no underscore path in the repo).
3. **Whether a served underscore path exists** - without one, a missing file is a latent risk, not a fault.

Legacy builder plus a served underscore path is the only broken combination.

Guard split: the gate asserts the deployment mode read from the repo's own workflow file plus the file's
presence where the legacy builder runs - both offline, because a gate that fetches live origins makes every
landing depend on GitHub being reachable. The live fetch of one underscore path belongs in the post-deploy
check, where a network failure is a fact about the deploy rather than a blocked landing.

## The cannot-decide sweep must enumerate under the profile the gate uses (2027-01-02)

keyhawk's sweep found fourteen, not thirteen: check_live failed with a traceback while the others abstained,
and it was missed twice because it reads git AND it is excluded from the ci profile - so a sweep driven from
the runner's list without that profile skips it.

The recipe is therefore: enumerate from `python3 scripts/check_all.py --list` **under the profile the gate
actually uses**, then run each guard with the instrument off PATH and read the exit code (1 = reported a
fault it never looked for; 3 = correct). A sweep that runs a different set of guards than the gate is
measuring a different gate.

## Pages serves with max-age=600, so a served-page check straight after a push can read the old deploy (2027-01-02)

loghawk's console was reported by another lane as still carrying a sentence fixed an hour earlier: the phrase
was gone from the deployed bytes and present in that lane's browser. GitHub Pages serves HTML with
max-age=600, so a cached copy outlives a deploy by ten minutes.

Rules: a served-page check must bust the cache - a unique query string per run or a no-cache request header -
and record which it did. A check that cannot bust it must say the page may be up to ten minutes old rather
than reporting a verdict as if it were current.

A hash comparison against the record is the safer shape: a cached page hashes to something the record does
not name, so the failure mode is a false red rather than a false green. A status-and-size check has no such
protection.

## The figures.json sweep: where one number lives twice (2027-01-02)

Asked for after four instances of "a right number in the wrong place". Walked every field of all
sixteen tools in figures.json for values restated elsewhere. 18 overlaps, two shapes:

- 16 are probe / probe_json entries that equal a figure's value verbatim (anveshana 2,
  beaconhunter 4, chainfish 2, dastavej 2, loghawk 2, phishscope 4). These are hand-written
  assertions that the tool's record at the pin still states the number - deliberately independent
  of the figure, so deriving them from the figure would make the check circular. They are guarded
  at the outcome: check_pins reports moved-values when the record no longer states one, and the
  move_pin pre-flight refuses a pin move on that state. chainfish's stale "36 of 41" was exactly
  this, and it is the case that proved the pre-flight.
- 2 are notes that carry another figure's value (dastavej's two 200 MB notes carrying the case
  size). Harmless: the note is copied verbatim from the tool's record, so it moves with the record
  rather than with the figure.
No figure value was found duplicated inside the pages that check_page does not already compare.

## The shape of a guard landing: three things in the same commit (2027-01-02)

Every new guard ships with three things in one landing, and a landing that carries two of them is
half a guard:

1. **A case that proves it can fail.** A planted fault in the field the guard actually reads, run
   through the guard, asserting the guard's own refusal - not a fixture that a human eyeballs.
2. **A test that runs it.** The case has to be executed by something CI runs, or it is a claim.
3. **A census entry, or a declared skip reason.** The guard is enumerated by name, or it declares
   why it cannot look, so the census can tell "not covered" from "covered and passing".

ioctrace shipped 1 and 2 without 3, and CI caught it after the push rather than before. The census
was working; the ordering was not. The rule is about the landing, not that repository.

The corollary, from loghawk's side of the same net: **a guard that exits 3 because it cannot look
is a skip with its reason, never a pass.** The gate stays green, prints the reason, prints no "ok",
and a test asserts all four of those facts so that counting a 3 as a pass turns the gate red. The
two rules together are what stop a wider enumeration from quietly converting "did not look" into
"looked and found nothing".

## A clean clone keeps passing where the runner fails: the inputs are not the same (2027-01-02)

Four times in one day a landing was green in a checkout and red in the runner, and every time the
cause was the same shape rather than four different bugs: the clone and the runner did not have the
same inputs. PhishScope's ci profile carries a data pack a fresh clone does not, so its guard had
nothing to compare and passed while the runner had everything and failed. sakshi compared
origin/main while the working tree sat on an older commit. dangle carried a preamble only CI skips.
soc-suite's gate read a figures.json that a note-collector had rewritten ten minutes earlier.

The rule: before calling a landing green, ask what the runner has that your checkout does not, and
what your checkout has that the runner does not. The usual answers are a data pack, a fetched ref, a
profile flag, a generated file someone regenerated, and a binary that exists on one box and not the
other.

Where a guard depends on any of those, it states which profile it ran under and says cannot-decide
when the input is absent. That is the skip rule one layer down, and it is the same reason: a green
produced without the input is not a weaker green, it is a different fact entirely. The shape that
works is PhishScope's: split the guard into a half that runs everywhere from what is in the
repository, and a half that needs the pack and says cannot-decide without it. The half that runs
everywhere is the one the failure case breaks, so the guard can go red in CI without the pack.

## A pin pre-flight checks the numbers it knows about, not the numbers the pin touches (2027-01-02)

soc-suite's move_pin pre-flight refuses to strand a figure: it re-reads every source listed in
figures.json and stops if one no longer states the number. On 2027-01-02 it let loghawk's pin move
from 7528b9e to 56353e3 through a real stranding, and the gate caught it one step later with
`check_readme_row_numbers`:

  STALE 'Throughput on a real log': states 12770 and loghawk:docs/SCALE.md does not carry it
  STALE 'Throughput on a real log': states 174634 and loghawk:docs/SCALE.md does not carry it

The number lives in README.md, and its named source is `loghawk:docs/SCALE.md` - a claim about
loghawk at the pinned sha. It is not a figures.json source, so the pre-flight never looked at it.
At 56353e3 loghawk publishes 229,662 lines/s and 16,794 events/s for the full pipeline; the hub was
still stating the previous run's 174,634 and 12,770.

The rule: a pre-flight has to cover the numbers the change touches, not only the numbers it already
knows about. Before a pin move is allowed, every row whose named source belongs to the repository
being pinned is re-read at the new sha, by the guard that owns that row. A pin change is the moment
such a claim has to be re-read; it is not a later landing's problem.

The general shape is worth keeping: a guard's coverage is the set of facts it happens to enumerate,
and a change that touches facts outside that set passes for a reason nobody wrote down.

## A local green reads the worktree, CI reads the commit: check the blob (2027-01-02)

ioctrace's committed build.json was 2671 NUL bytes while the worktree held a valid record of the
same length. core.checkStat was unset, so git's stat cache called the file unchanged and
`git add -A` kept the zero-filled blob. Every local check passed because it read the worktree;
eight CI legs died with JSONDecodeError because they read the commit.

The check before a push is the blob: compare each tracked file's index blob against
`git hash-object` of the file, bypassing the stat cache, and treat an all-NUL tracked file as its
own named failure rather than as a mismatch. A mismatch is an edit that never got committed; zero
bytes is a write that never landed.

Where it lives: one place per landing path, not one copy per repository. push.sh makes the
comparison inline for the thirteen repositories that land through it. soc-suite does not - it lands
through scripts/land.py - and that path had no such check at all until 2027-01-02, when land.py
started running the repository's own scripts/check_staged.py before its temporary commit. The
lesson is not "add a copy", it is "find every path a landing can take and check the blob on each".
A repository that lands by two routes has two gates, and only one of them was ever written.

## A guard that names a file must survive two mounts (2027-01-02)

chainfish's new self-test stage went red on Windows and nowhere else: check_headings,
check_svg_bounds and check_theme_control each printed a page with a bare
`os.path.relpath(path, ROOT)`. Their self-tests hand them a file in a temp directory, and on the
Windows runner the temp directory is on C: while the checkout is on D:, so relpath raised
`ValueError: path is on mount 'C:', start on mount 'D:'`. The self-tests could not run at all, so
45 of 47 ran and the stage correctly refused.

A guard that prints a path needs a fallback to the basename rather than a bare relpath. This is the
clean-clone-vs-runner family from the other direction: not different inputs but a different
filesystem layout, and it fails where the guard describes its own input rather than where it
compares. It surfaced because the self-test stage was added at all - the argument for running every
guard's own proof on every platform rather than only where its author was sitting. Lanes should
grep their guards for a bare relpath on a path argument; three turned up in one repository.

## A note that cannot fail is a pass wearing a note's clothes (2027-01-02)

soc-suite's README guard classifies unit mismatches as NOTES because the row may be right and the
file may store the number in another unit. On 2027-01-02 a throughput row was set to 999,999 lines
per second as a probe and landed: docs/SCALE.md states peak memory as "1" MB, 1 MB is 1,000,000
bytes, 999,999 sat inside the 0.1% conversion tolerance, and the guard printed

  NOTE UNIT 'Throughput on a real log': states 999999, and the source carries 1 - bytes against MB

then passed the row. A wrong throughput figure sat beside a right corpus size and the guard called
it fine.

Anywhere a check classifies something as informational, ask what would have to be true for it to
fail. If the answer is nothing, it is a pass. Same family as the vacuous green and the guard that
exits non-zero with no verdict, seen from the third side.

The fix was the class rather than the tolerance: the unit has to follow the number the row states,
not merely appear in the row. The row has a 57.2 MB peak in it, so a row-wide test would have
licensed the same fault again.

## A probe that stages more than the probe measures the wrong tree (2027-01-02)

Proving that a guard refuses a planted fault, three attempts in a row used `git commit -a` on a
scratch branch. That committed the fix under test along with the planted fault, so switching back
to main discarded the fix twice and the guard kept passing - and the first reading was "the fix
does not work" rather than "the fix is not here".

A probe stages only the thing it is planting, path-limited (`git commit -m probe README.md`), and
leaves everything else in the working tree where the guard under test reads it.

Related, same evening: a test that ends in `assert ... or True` is worse than no test, because it
reports as coverage. It was removed rather than repaired.

## Noise is where the next real warning hides (2027-01-02)

loghawk's check_write_has_check.py opened every script with `open(path).read()` and never closed
it, so the unit run printed a ResourceWarning per file - dozens of them, on every run. Nothing
failed, so nothing was done about it. That is the cost: a warning emitted on every run of every
file is noise, and noise is where the next real warning hides. A run that always prints thirty
warnings is a run nobody reads.

Same family as a note that cannot fail, from the other side: one classifies a defect as
information, the other buries a defect in information. Both end with the same sentence - the check
said something and nobody could tell whether it meant anything.

The fix is cheap and belongs in the landing that notices it: close the file (`with open(...)`), so
the run is quiet and the next warning is the only one on the screen.

## An invalid workflow file fails silently: zero jobs, no log, a failure that names nothing (2027-01-02)

loghawk's publish.yml carried `uses:` and `with:` twice in one step. YAML keeps the last key, so the
file parsed as one step with no `uses` and GitHub rejected the workflow as invalid. An invalid
workflow does not fail like a red job: it creates a run for every push, the run has zero jobs,
finishes in the same second, and the check-run says failure. Nothing to read, nothing to fix, and a
lane can burn an afternoon hunting inside a job that never existed.

Any lane reading a red workflow checks first that the run has jobs at all. `gh run view <id>` with
an empty job list is the tell, and the API answers it directly: `/actions/runs/<id>/jobs` returning
`[]` next to `conclusion: failure`.

The guard is the right shape and worth copying: parse every workflow with a loader that refuses
duplicate keys, require a `jobs` mapping, and exit 3 rather than 1 when the parser is missing - a
guard that cannot look is a skip, not a green.

## A flag in a positional slot becomes data (2027-01-02)

`push.sh <repo-dir> <message> [paths...]` reads its first two arguments positionally. Running
`push.sh /tmp/sakshi-apply --dry-run README.md` therefore made "--dry-run" the commit message and
README.md a path, and pushed a one-line commit to sakshi's main with a flag for a subject. The
intended no-op was a real landing on a public repository.

Any command with positional slots refuses an argument that starts with a dash where data belongs.
The check is one `case "$msg" in -*)` and it costs nothing; without it, a mistyped flag is
indistinguishable from a subject, and the tool does exactly what it was told.

The revert took two minutes and is in the history rather than erased, which is right: the record
should show that a dry run pushed once, and the guard that now stops it.

And the sentence to keep: **a dry-run flag the tool does not recognise is not a dry run.** The
command looked safe because of the word in it; the tool never agreed. Any script with positional
arguments rejects unknown flags by name rather than absorbing them into a positional slot, which
push.sh now does in both places - the message position and the flag loop.

## A new guard needs a sentence saying which existing guard it is not (2027-01-02)

Tonight I ported a guard into eight repositories. Every one of them already had it under another
name: `check_worktree_matches_index.py`, whose own comment states the mechanism exactly - "it hashes
every tracked file and compares it with the blob the index holds, so a tree that disagrees with HEAD
is caught without a hook and without a commit to inspect". Eight repositories' censuses refused the
duplicate within minutes of the push (`is neither faulted nor declared`, `check_guards_can_fail`),
and all eight ports were reverted.

Before adding a guard, search the fleet for one that already does it - by behaviour, not by
filename. A new guard carries one sentence saying which existing guard it is not, and why the
existing one does not cover the case. That sentence is the difference between closing a gap and
widening the census.

The census earned its keep here in a way nobody designed: it caught a redundant guard, not a
missing one.

## A hook whose guard is missing stops work; say so and allow the commit (2027-01-02)

Installing a pre-commit hook that runs `scripts/check_committed_bytes.py` in nineteen clones, then
removing the untracked guard copies from the eight repositories that never committed it, left hooks
pointing at a file that was no longer there - so every commit in those clones would have been
refused, by a check that could not look.

That is this morning's clause-3 rule arriving from a new direction: a missing file is not the same
finding as a wrong commit, and turning the first into a work stoppage is how a missing dependency
becomes a permanent waiver. A hook whose instrument is absent says so loudly and allows the commit;
only a hook that looked and found a zero-filled blob refuses.

(On this box the question is moot: `GIT_CONFIG_PARAMETERS` carries `core.hookspath=/dev/null`, so
hooks are inert unless a command unsets it. Every hook installed tonight was removed again.)

## A guard's own description is not evidence of its coverage (2027-01-02)

`check_worktree_matches_index.py` said it hashed every tracked file and compared it with the index.
The docstring was true of the intent and false of the code: it asked `git status` which paths were
dirty and only looked at those, so a path git called clean was never hashed. A tracked file whose
index blob had been replaced with the empty blob was reported as covered - 526 of 527 files hashed,
exit 0 - and sixteen repositories came to be recorded as covered on the strength of that comment.

The corrected guard (beaconhunter 7b6e02e) does not consult git status at all: it walks every path
`git ls-files` returns, counts a deletion instead of skipping it, and returns cannot-decide (3) when
the paths compared plus the deletions counted do not add up to the paths git lists. `dirty()` is
gone. The population assertion is the part that makes "hashed and compared" checkable rather than a
claim: check that number is present in each copy before trusting a copy.

The proof is the planted fault, not the pass line: clean reads "527 of 527 tracked file(s) hashed and
compared" exit 0; the index_stale fault reads "drift: README.md differs from the blob in the index,
and git calls it clean" exit 1; the truncate-add-restore shape reads the same drift line exit 1.

Read what a guard enumerates, not what its comment claims about it. A guard verified where it was
written is unverified: run it post-commit at the new head, and enumerate every record guard the
landing can move.

## A retry loop keeps the reason it failed, not just the fact (2027-01-02)

overmatch's live job exited 1 with "the deploy never picked this commit up; that is a red, not a
pass" after all twenty attempts had exited 3 saying "could not ask which commit Pages deployed
(HTTP Error 403: rate limit exceeded)". The deploy was fine; the instrument was rate-limited, and
the loop collapsed twenty could-not-ask answers into a verdict about the deploy.

Exhausting twenty attempts that all said "rate limited" is not the same finding as twenty attempts
that all said "the deploy is stale", and a loop that collapses both into one exit code has thrown
away the only information it collected. The loop now keeps check_live.py's output, classifies each
exit-3 attempt as could-not-ask or a real answer, prints both counts, and exits 3 with its own label
when every attempt was a question the instrument could not ask (overmatch 79a6e01).

## A probe that reads text treats a sentence as a fact about behaviour (2027-01-02)

The fast gate decided whether to hand a guard `--check` with `"--check" in the file's text`.
sakshi's `check_flag_returns.py` mentions `--check` in its docstring only, so the fast gate
handed it an argument argparse does not accept and the guard exited 2 at the runner. Caught by
inspecting one guard, not by the gate.

fast-gate v1.4 (soc-suite b0e3302) parses the script and asks its own parser: an add_argument
naming --check, or a comparison of --check against argv. A docstring mention no longer counts.

## Three harness rules from the beaconhunter guard fix (2027-01-02)

1. A crash is not a refusal. A harness that counts any non-zero exit as "the guard refused" will
   pass a case where the guard raised before it looked. beaconhunter 978487e makes the guard return
   cannot-decide when git cannot read a repository instead of raising; before that its two cases had
   been passing without the guard ever running.
2. Scaffolding can undo a fault, so a harness must know what its own setup writes. bce6f64: the
   harness's `git commit -a` over an index fault restaged exactly the bytes the fault withheld, so
   the fault undid itself and the case reported "passed with the fault planted". An index fault
   needs a case that commits nothing (HISTORY_CASES placement, CASES run in a file copy with no
   index to plant in).
3. A mock of the function under test is not a test. 015e301 removes two tests that mocked dirty()
   to keep the guard quiet; the mocks go with the function.
Proof for every copy: index blob replaced with the empty blob, the truncate-add-restore zero-blob
shape, the clean run stating N of N, and a copy with no .git printing "cannot decide: git cannot
read a repository" exit 3 rather than crashing.

## The zero-blob repair is hash-object plus update-index, not re-adding (2027-01-02)

ioctrace 1.1.494: `git add` skipped README.md, index.html, console.html and console_drive.html
even after all four were named on the command line. What worked:

    git hash-object -w <path>
    git update-index --cacheinfo 100644,<sha>,<path>

Naming the paths and re-adding them does NOT work - git add consults the stat cache per path.
A check that opens the file and looks for NUL bytes would have passed all four times: the subject
is the blob, and the worktree is always correct.

## A repository with its own commit trailer is not landed through push.sh (2027-01-02)

chainfish's check_commit_identity requires "Committed-by: scripts/commit.sh" on commits after that
script became the only path. Two commits made with the generic push.sh failed the guard at CI.
Land such a repository with its own scripts/commit.sh (and its build record in its own commit).

## Two lanes in one repository: push.sh's refusal is the coordination (2027-01-02)

chainfish's fast-gate adoption (a92a769, 285af2e, 26206d6) landed while its own lane was
mid-landing. The lane's push was refused by push.sh, it rebased onto the adoption tip, re-ran the
gate, and nothing was lost. That is the mechanism working, not a collision to design around.

A first reading blamed the build record: docs/build.json hashes 54 files and every one is under
docs/ - no script, no workflow, no gate-declaration.json - so an adoption commit needs no record at
all. The record chainfish regenerated was for its own docs/GUARDS.md edit, which is in the hashed
set. The record's comparison is already the scope it should be; do not narrow it.

## A harness digest must cover whatever the fault can touch (2027-01-02)

keyhawk's check_guards_fail.py hashes the tree and skips .git, so an index_stale fault - which
leaves every file on disk byte-identical and changes only .git/index - read as "the mutation
changed no byte in the copy". Any digest that ignores .git cannot see a fault that lives in the
index. A new mutation kind whose fault lives somewhere the digest does not hash needs the digest
widened in the same commit. Same shape as everything else tonight: the instrument not seeing the
subject.

## A verbatim copy is the file; the repository has opinions (2027-01-02)

Four repositories, four harness shapes - keyhawk's copy-and-mutate with a tree digest, anveshana's
CASES with an args field and a mutation return value, dastavej's text-edit cases with an opts
dict, vajra's JSON-driven guard_failures.json - so batching by shape does not work. One at a time,
with a checklist.

Checklist before pushing a copied guard: grep the target's tests for the old guard's function
names and its message strings, and run the target's own test suite locally. Every red so far was
a convention the verbatim file could not know: keyhawk's uppercase CANNOT DECIDE message, dastavej's
guard.blob_hash() call, vajra's guard.differs() call and its 'unmodified' expect string.

## Three of fourteen repositories cannot prove any guard (2027-01-02)

After the worktree/index guard landed in beaconhunter, keyhawk, anveshana, dastavej, vajra,
chainfish and sakshi, the remaining seven split:

* PhishScope (57 guards), loghawk (50) and overmatch (34) have a fault harness under a different
  name: check_guards_can_fail.py (840 and 444 lines) and check_checks_can_fail.py (813 lines). They
  are propagation, with the same checklist.
* dangle (51 guards), kapala (15) and shruti (26) have no fault harness at all: no guard in them
  has ever been shown to fail. "Fourteen repositories carry a guard" and "fourteen repositories
  carry a fault harness" are different statements and only the first is true.

## A grep result is a result about the grep (2027-01-02)

Twice in one day, same lane. Morning: sixteen of seventeen repositories were recorded as carrying
the worktree guard because a search found check_worktree_matches_index.py everywhere - the guard
was there and did not cover the fault. Evening: four repositories were reported as having no
fault harness because a grep for "guards_fail|can_fail" missed their filenames - kapala and
shruti call it check_guards.py, dangle proves its guards through check_self_tests.py and unit
tests. The answer was right about the search and wrong about the fleet.

## What "proved" means in the census (2027-01-02)

A guard is proved if a fault harness planted a fault and the guard failed, OR if a unit test
exercises its failure path. Both are real. dangle: 8 proved by a self-test that ran, 45 proved by
a unit test that ran, 0 with no case at all. A census that counts only the first understates such
a repository by 45 guards. loghawk is the one repository with a real gap: 51 check_*.py, 34 named
in a test, 17 named in no test at all, and check_checks_can_fail.py proves generators rather
than guards.

## A planted fault is source, and every guard that scans source will read it (2027-01-02)

The loghawk fault harness planted a writer script whose body was `open(OUT, "w").write(...)` and
embedded it as a string in `scripts/check_guards_fail.py`. check_atomic_writes refuses any
write-mode open under `scripts/`, so it refused the harness itself: the fault planted to prove
check_write_has_check was a real fault in check_atomic_writes, and CI was red for a reason nobody
had asked about. The fix is `open_atomic` in the planted body, so the harness writes code that
would pass the guards it is testing.

Two rules follow, and they hold for every repository's harness:

* A fault harness is a script in the scanned tree. Its fixtures are source. Before adding a case,
  ask which guards read the file the case lives in - not the file the case mutates - and run
  them.
* The same trap catches file restores. Putting a deleted fixture back with `open(path, "wb")`
  re-introduces the write-mode open the case had just deleted. Restore with `shutil.copyfile`
  from a copy kept beside the tree.

The trap caught the fix as well as the fault: the first version of the served_files case put the
deleted fixture back with a write-mode open, which re-introduced exactly the write-mode open the
case had just deleted, and check_atomic_writes refused the harness a second time in the same
hour. A reader who sees only the first catch will read it as a one-time mistake; it is not, it is
what happens whenever a harness handles the same bytes it is testing for.

The census is the other half: a harness that lists only the guards it has cases for reads clean
while a guard added tomorrow sits in none of its lists. Enumerate the guard glob, and fail when a
guard is in no state - planted, proved by a unit test, or declared with a reason. In loghawk that
check is what moved 13 declared guards down to 3.

## Never edit a large file by string offsets (2027-01-02)

A slice computed from an earlier read is correct only for the bytes that were measured when it was
measured. Any edit in between moves every offset after it, and the failure is silent in both
directions: the replacement lands in the wrong place, and everything the slice cut away is gone.
Use a plain replacement of a string you have just matched, or a line-range edit on a file you have
just read; if neither fits, insert at the top or the bottom and leave the rest untouched. The gate
catching it as a collection error is the recovery, not the rule.

From the PhishScope lane: a slice on stale offsets deleted 660 lines of a fault-case list, and the
gate caught it as a collection error before anything was staged.

## A guard that could not check must say so (2027-01-02)

A 0 that means "nothing to report" and a 0 that means "everything fine" are the same byte and must
not be the same code. chainfish found its README check skipping every remote check when the network
was unavailable and returning 0, so a README whose live link answered 500 read green; it now
returns 3 with the count of checks it did not make. That was the third appearance of the shape in
one day - an index guard that stopped counting a file it could not explain, and a retry loop that
collapsed rate-limit exhaustion into a stale-deploy verdict.

The pattern is invisible from the outside: a guard returning 0 for two different reasons looks
identical in a green log, which is the "two failures sharing one counter" problem in a new place. A
sweep of eighteen repositories found sixteen branches that said they had skipped and returned 0;
eight were real and eight were the scanner misreading a self-test, a --write path or a branch that
returned 1 or 3. The real ones shared a tell: the sentence printed said "cannot decide" and the
exit code said fine.

Where a repository has a skip code, use it and name the dependency (PhishScope: 77 with a
`skip: <dependency>` line, so the runner can tell an honest skip from a dark guard in a job that
installs the thing). Where it does not, 3 is cannot-decide. Both are verdicts the sweep prints;
neither is a pass.

## A guard that reads a document must read it the way a reader copies from it, and say how many items it found (2027-01-02)

A check on the commands a page or a README advertises matched `loghawk <word>` anywhere in the file.
It found prose ("loghawk should ...", "loghawk export --rules ... carries the set as a single
file"), so it was narrowed to lines carrying a flag or a path - which dropped the prose and missed
the hero command itself, because the page writes it as `<b>$</b> loghawk detect ./logs ...` and the
markup sits between the prompt and the command. The defect the guard existed for was invisible to
the guard built to find it.

Two rules follow. Read the place a reader copies from - a fenced block in Markdown, `<pre>`/`<code>`
on a page, a line starting with `$` after the tags are stripped - not the shape of the text. And pin
a floor on how many items the extractor found: an extractor that matches nothing parses nothing,
fails nothing, and reports agreement. Thirteen command lines is the number measured when this rule
was written; a page rewritten into a shape the extractor does not understand has to fail loudly
rather than pass quietly.

## A check that is new cannot be its own evidence (2027-01-02)

A change that added a premise check to a fault harness was pushed with the gate green and was wrong:
the fingerprint it compared could not see a commit, an index flag or an already-modified file, so it
reported that nothing had moved when something had. The gate could not have caught it - the check was
the thing being added, so the gate had nothing to compare it against. The evidence had to come from
outside the check: replacing a fault command with `pass` and reading the refusal, which the lane did
after the push rather than before it.

The rule: when a change introduces a check, the proof that the check is right has to come from
somewhere the check does not control - a hand-run against a known-wrong case, or a case written
before the change that now behaves differently. A green gate on the commit that adds a check says
only that the check agrees with itself.

Same lane, different defect: a budget that is printed only in the failure branch is not a budget. Its
full-profile ceiling note was printed only when the ceiling was exceeded, so a passing nightly said
nothing about how much of its budget it used; it now prints the total against the ceiling on a pass
as well. Any limit worth having is worth printing every time it is checked.

## A revert without its reason is a waiver without its reason (2027-01-02)

Four repositories received the same new guard file within thirty seconds and reverted it within six,
and all four revert bodies were the single line "This reverts commit <sha>." No reason, anywhere. The
next lane then spent a run establishing whether the guard was wrong, whether it was mis-targeted, or
whether the batch had landed badly - and the answer was none of those: the file duplicated a job
another guard already covered, so backing it out was correct and nobody wrote down why.

A revert is a decision. A decision whose reason lives only in someone's head is one the next person
has to re-derive, and the cost lands on whoever arrives next rather than on whoever decided. One
sentence in the revert body - what was wrong, or what would make it right - costs nothing and saves a
run.

## A batch that treats every repository the same breaks the one that differs (2027-01-02)

Nine repositories were pushed through one loop. Eight landed; the ninth was refused by its own guard,
because that repository's landing path is `scripts/commit.sh`, which writes a `Committed-by` trailer
that its history guard reads for, and the loop called the fleet's `push.sh` instead. The rule was in
the lane's notes and had been applied correctly to that repository hours earlier - the loop lost it.

Before a multi-repo push, check per repository, mechanically: does it have its own landing script, and
does its history guard read for a trailer that script writes. Care taken across nine repositories is
not a plan; a pre-flight is.

## A rewrite is permitted in one shape (2027-01-02)

A commit that bypassed the landing script cannot be repaired by a follow-up when the guard reads the
whole history rather than a landing range: the follow-up is newer than the boundary too, and is
refused for the same reason. The repair is to rewrite that one commit's message, and only in this
shape: the rewrite changes the message and nothing else, nothing is built on the commit being
replaced, `git reset --soft` takes it back so the tree is never re-edited, the replacement is made
through the landing script so the repair itself carries the trailer, and the push is
`--force-with-lease` pinned to the exact sha being replaced. Anything else - a changed tree, a commit
with work on top of it, an unpinned force - is a different decision with a different cost.

## A probe that re-creates a file changes its mode (2027-01-02)

A behavioural probe that measured a guard planted its faults by `os.unlink(path)` then
`open(path, "wb").write(saved)`. Re-creating a file that way gives it mode 644, so every file the
probe touched lost its executable bit, and the guard under test then reported a mode difference that
the probe had created. Restore a probed file with `shutil.copyfile` from a saved copy, or with
`git checkout -- <path>`, never by re-creating it - the same lesson as the fault harness's write-mode
open, in a place that looks like test scaffolding rather than code.

## Registration is not one list (2027-01-02)

A guard is orphaned when the register that should name it does not, and the register is not always the
one the author had in mind. Three shapes were measured in one night, in three repositories:

* pramana has two: the gate list in `scripts/check_all.py` and the individually named steps in
  `.github/workflows/pramana.yml`. A gate in the first and not the second is run by nothing, and the
  repository's own suite says so - "gates in check_all that the workflow never names:
  ['scripts/check_worktree_matches_index.py']" - which is a register checking a register.
* netram's guard set lives in `tools/`, and `tools/tool_coverage.py` reads the workflow to decide what
  runs. A guard added there without a step is orphaned, and the tool prints the count that shows it:
  "14 script(s) in tools/, 10 named by a workflow step, 4 declared, 0 unaccounted".
* kavacham computes the unnamed set from the workflows themselves rather than from a list, so a new
  guard is run without anyone remembering to add a step.

Before assuming registration is one list, find out what the repository's runner actually reads. And
when a guard is added, the fault harness is a second register: a guard with no planted-fault case is a
guard nobody has seen fail, and kavacham's floor is the number of cases its harness declares, so
raising it below that number is a red build rather than a quieter run.

## A replace that keeps the number true is invisible (2027-01-02)

Credited to the beaconhunter lane. A replace that turns one true number into another true number is
invisible to every guard, because the check that would catch it is a reader. So a replace over prose is
only safe on a string that is unique to the sentence you mean - and a number is never unique. Edit the
sentence, or add the uniqueness assertion first and let it refuse.

## A plant that carries the value it breaks goes stale (2027-01-02)

Credited to the loghawk lane. A planted fault that hard-codes a copy of the value it breaks stops
finding anything to break the first time the artefact changes, and the harness then reports the
staleness as the guard failing. loghawk's build-stamp plant carried a page digest, so when the page
changed the case reported a fault that was not there; it reads the record's own digest and zeroes it
now. Read the value out of the artefact and break that. A fault that does not know what it changed is
not a fault, and a fault that carries a hard-coded expectation cannot tell "I broke it" from "it moved
on its own".

The same shape, from sakshi: a performance-page plant anchored on "101,782 bytes" stopped existing when
the page changed, and the harness reported the case as out of date rather than the guard as failing.
Re-anchored to the figure the page now carries.

## A cost declared on one machine and enforced on another is about the wrong thing (2027-01-02)

Credited to the sakshi lane. The same guard, measured twice on the same day: 0.562-0.597s on the
authoring box where 0.58s was declared, and 0.92s on ubuntu-latest, where the gate enforces it, with
`samples()` returning the same 13 inputs at both ends. The work had not grown; the machine was
different. Five repositories declare gate costs and all five declared them on the authoring box while
the gate ran on the runner, so eleven of 152 declared fast guards were already over a ceiling measured
somewhere else.

The fix is the machine dimension, not a re-measured number: the declaration names the machine its costs
came from and carries a factor per machine, and the ceiling scales a declared cost by
factor(running)/factor(declared). A machine with no entry gets no factor, which is the conservative
direction - a gate that loosens when it cannot tell what it is running on is worse than one that fails
loudly. The failure names the machine, both factors, the ratio and the ceiling.

Two corollaries. A declaration that only passes because of the ceiling floor is not a declaration: if
the measured figure and the declared figure disagree, the declared figure is wrong however green the
gate is. And a declaration whose `reference_machine` is prose ("this box, 2027-01-02") has to be
resolved to a table key, or the lookup matches nothing and the factor silently never applies.

## A lookup that matches nothing looks exactly like one that matches everything (2027-01-02)

The machine-factor table was keyed on exact machine names and every existing declaration said "this box,
2027-01-02". No key matched, no factor was applied, and the feature read as working while scaling
everything by 1.0. The default it fell through to was a plausible answer rather than an error, which is
why it was invisible.

A table keyed on a name has to be shown to match the names that exist in the data, not the names the
author had in mind. The test that catches it is to point the feature at the real declaration rather than
a fixture - a fixture written to match the implementation will always match it. That is "a check that is
new cannot be its own evidence" applied to data instead of to a guard.

## A measurement file must carry the identity of what it measured (2027-01-02)

Credited to the beaconhunter lane, two rules in one. Any file that holds a measurement carries the
commit sha and the input it measured, so a stale file announces itself instead of being read as current;
a results file without that is not evidence, however recent its timestamp looks. That lane nearly
published 31.11s and 47.5 MB/s from a `/tmp` file left by an earlier session, and only the old sha
inside it caught it.

And a tool that cannot find its input must say "input not found at this path", never "no results" or
"not possible". The two are different failures and only one of them is about the world. The same lane
committed a note saying its benchmark could not be re-run on that box when the corpus had been on disk
the whole time.

## A patch's declared sha is a claim about the patch, not the repository (2027-01-02)

`git am --committer-date-is-author-date` preserves a sha only when the tree matches. Applying a patch
cut against a base that has since moved produces the same message, the same author and a different
commit, and nothing about the command says so. Twice in one night the record commit then named a commit
that existed nowhere.

So a record commit is regenerated from the head that exists after the apply, and when the resulting sha
differs from the one the patch named, the commit message says so rather than the record naming a commit
from another tree. A record has to describe the thing it is actually attached to.

## The instrument can be missing two ways (2027-01-02)

"The instrument is missing" has two shapes: the repository is not one, and the tool is not installed.
`sakshi`'s `check_staged` answered the first with cannot-decide and the second with exit 1, so a machine
with no git on PATH reported a fault that was not there - and the copy carried the hole into every
repository it reached. keyhawk's own `tests/test_cannot_decide.py`, which runs every guard with git off
PATH, is what found it. Handle both, and say which one it was.

## Three shapes of one silent skip, in three repositories, in one night (2027-01-02)

`check_readme_row_numbers` was found broken three times, independently, in three repositories:

* soc-suite: it caught `SystemExit` from its own check, printed a skip and returned 0, so a repository
  with no readable table read as clean.
* chainfish: the same shape, found the same way, minutes later and without coordination.
* sakshi: it skipped any row whose cell count did not match the header, so a row that had lost its
  source cell was reported as "0 problems, 12 numbers checked" while never being examined. It now
  reports MALFORMED naming the row and both counts.

That is not a bug any more; it is a guard that was never designed to notice its own blind spots. Two
lanes finding the first shape in two trees, uncoordinated, is what makes it a shape the fleet produces
rather than one author's mistake.

chainfish drew the line the section needs: sixteen rows in tables that name no source stay printed
rather than failed, because they are outside what the guard can read rather than checked and found
clean. A guard that cannot read something must say what it could not read, and must not fold it into
either the pass or the fail.

## Naming the wrong cause is worse than naming none (2027-01-02)

Credited to the dangle lane. Every rule in this file says a guard that could not check must say so.
This is the one failure that rule does not cover: the guard did say so, and it named the wrong
package. Two imports shared one `try`/`except`, so the handler reported whichever it reached first,
and a missing `fontTools` was reported as "no brotli" - a missing woff2 decompressor. Two nights of
red platform legs went after brotli, which installed fine on every leg.

A wrong name is actionable, which is what makes it worse than none: it sends the next reader after a
package that is present. Ask for each instrument separately and name each one separately - "no brotli,
so a woff2 file cannot be decompressed" and "no fontTools, so a woff2 file's cmap cannot be read" are
different facts about different dependencies.

## A known fault outranks cannot-decide (2027-01-02)

Credited to the dangle lane. A tree with a bad fallback stack and no brotli returns 1, not 3. This is
the inverse of the rule enforced everywhere else and it needs stating, or "cannot decide" becomes a
place to hide a defect you already know about. Say it is wrong when you know it is wrong; say you
cannot decide only when you genuinely cannot.

Two testing rules from the same lane: a case that mutates process state has to restore it (a case that
set `sys.modules["brotli"] = None` and did not put a working module back poisoned the cases that ran
after it in the same process), and run the runner CI runs - that lane's local passes were pytest while
CI runs unittest, which is why the red survived. Evidence taken somewhere other than where the verdict
is given is not evidence.

## A guard is canonical in its question, not in its code (2027-01-02)

"Carry the canonical guard" is one name and one question, not one file. Two of the five repositories
that carry `check_staged` had behaviour inside it that a straight copy dropped - chainfish named the
untracked files it had found, keyhawk compared modes so a staged chmod was caught as well as a content
edit - and in both cases the repository's own test is what said so. A copy that drops them looks green
on the shared batch tests and is quietly worse than what it replaced.

And the other half, which matters more: sometimes the divergence is not a repository's special case but
the repository being right. Keyhawk's mode comparison was not local behaviour; the canonical was wrong.
It asked the staged diff whether a path was staged, and that list names a path for a mode change alone,
so a staged chmod beside an unstaged content edit passed in `--intends-all` mode - the mode a pre-commit
hook runs. The canonical now compares the index blob with the worktree blob. So when a copy fails a
repository's own test, the first question is not "what does this repository need that the canonical
lacks" but "which of the two is correct".

Operational consequence: a port is a graft per repository, proved by running that repository's whole
suite, not the shared tests alone. If three of five need local behaviour inside one guard, the end state
is a shared comparison core plus a named per-repository hook, so the divergence is explicit in the code
and exercised by that repository's own tests. That is a change for a quiet night with the fleet green;
it is recorded here as debt, with chainfish's untracked note and keyhawk's mode comparison as the
examples.

## A rewrite is proved against every case the original passed (2027-01-02)

The batched `check_staged` shipped with two new tests that assert invocation counts - one batch call,
zero per-path calls - and they passed while the guard had stopped catching a case the slow one caught.
The new tests were written by the person who wrote the bug; the old tests are the behaviour.

So a performance rewrite is proved against every case the original passed, not only against the tests
written for the rewrite. Two mechanisms answering one question is a defect; one mechanism answering the
question and another explaining the answer is a refusal a reader can act on, which is why keyhawk's mode
helpers stay.

## Prose with backticks or a dollar sign never goes in a quoted shell argument (2027-01-02)

A commit message passed as a double-quoted shell argument had two backticked fragments in it, the shell
executed them, and the sentence now reads "the loop then asked , which is ." instead of naming the
function and the git command. The code comment carries the explanation, the message does not, and it was
not force-pushed to repair: a force-push on a public repository other lanes pull from costs more than a
garbled sentence.

Every commit message, body and prose argument goes through stdin or a file, never as a quoted argument.
The same rule that keeps a `$50` from becoming `0` in a message keeps a commit message from losing its
subject.

Note for a reader of soc-suite's history: commit bb8a50e's message is damaged in exactly this way.

## A test that passes with the old code and the new code is not a test (2027-01-02)

Credited to the sakshi lane. The first fixture written for the per-direction change was vacuous:
http-body-carve.pcap has zero bytes on its client direction, so the old gate and the new gate both
fired and the test was green under either. It was found by mutating the gate back to the old
behaviour and watching the test still pass - which is the only way a test can be shown to distinguish
anything.

So a test for a change is proved by breaking the change and watching the test fail. A fixture that
cannot express the difference the change makes is not evidence, however green it is. This is "a check
that is new cannot be its own evidence" applied to a fixture rather than to a guard.

## A number that looks bad and is correct does not get moved (2027-01-02)

Credited to the sakshi lane, which went looking for its weakest figure and found 43.83% unread on one
capture - and then reconciled the classes exactly, traced 30,720 of the 31,414 bytes to a single
response body whose head sits in 6,400 bytes the capture never contained, starting inside a JPEG's
APP13 segment with the SOI marker absent. The number stayed where it was.

The temptation with a figure that reads badly is to move it: re-cut the class boundary, exclude the
capture, count the bytes differently. The discipline is to explain it instead, in the record, so the
next reader can check the explanation rather than trust the number.

## A limit measured on one capture is said on the page, not only in the report (2027-01-02)

Credited to the sakshi lane. Only one capture in the corpus has a large one-sided silent direction,
so the size of that gain cannot be shown twice: the mechanism is proved on the repository's own
fixture and the second capture exercises the same path at one byte. That limitation is a paragraph in
docs/METHOD.md beside the unread-reason rules, which is where a reader meets the claim.

A measurement whose generality is smaller than the claim it supports says so where the claim is made.
A report that carries the caveat and a page that does not is a page that states more than was measured.

## A description that moves no number is still worth having (2027-01-02)

Credited to the sakshi lane, and it is the positive form of every rule above. Its frame-grammar work
tests four length-prefix grammars - ASCII decimal plus NUL, 2-byte big-endian, 4-byte big-endian,
4-byte little-endian - and accepts one only when it consumes every byte of a direction with no
remainder and at least two non-empty messages. On the XWorm capture both directions frame under the
ASCII-decimal grammar with zero bytes left over; across all 28 captures only 2 of 8 silent directions
frame at all, which is what makes it a measurement rather than a fit.

None of that moved a figure. XWorm still reads 3,019 unread bytes at 27.65%, id1-cn still 31,414 at
43.83%. The lane could have called the protocol identified and moved a number; it reported what the
bytes prove and refused to name a protocol it cannot name.

That is what makes the numbers that do move believable. A description that adds understanding without
adding a claim is the cheapest kind of honest work, and a fleet that only counts the changes that move
a figure will not do it - so say so when it happens.

## Reading a matrix: the conclusion field, not the row (2027-01-02)

Credited to this lane, which made the mistake twice in one night and then wrote the procedure down.

What happened: two pushes were reported green off a check-run list read before the jobs had
finished. The first time the job was still queued; the second time it had already finished red on
the commit before the push's head, and the report said green because the read happened before it
started. Queued is not green. It is also not red - it is open, and an open row cannot be reported
either way.

The procedure, in order:

1. **Read the `conclusion` field of every job at the sha.** Not whether a job appears in the list,
   not whether the run exists. `success` is green. `skipped` is neither. Everything else -
   `failure`, `cancelled`, `timed_out`, `startup_failure`, `action_required`, `stale` - is red,
   whatever the other jobs say. One red is a red matrix.
2. **`conclusion: null` with `status` queued or in_progress is open.** Report it as open and read
   it again later. A report that says "green" while one row is open is a false claim about the sha.
3. **No run at all is not a pass.** A sha with zero check-runs has not been checked; that is a
   workflow-filter question (which paths trigger which workflow), not a green.
4. **Only the head of a push gets a run.** Pushing four commits at once produces a matrix for the
   fourth, and nothing for the first three. So a red at the head may belong to an earlier commit in
   the batch, and a commit that was never separately checked is not thereby proven: the head's red
   is the evidence for the whole batch, and bisecting inside the batch is how you find which commit
   it belongs to. In this lane's case three prose commits rode in untested and the red surfaced two
   pushes later, naming a guard rather than the commit that broke it.

The reading, in one line: for each job at the sha, `conclusion == "success"` or the row is not
green; if any row is open, the sha is not yet answerable; if there are no rows, nothing was checked.

## A planted fault must land in the field the guard reads, and the case must prove it landed (2027-01-02)

Three instances in one night, all of them the same shape: a case that staged a fault in a field the
guard does not read, or in a field the runner silently rewrote, and then reported the guard as
broken or as working when it was neither.

- **sakshi, the chmod-behind-edit case.** The plant changed a file's content behind a mode change,
  and the guard read the mode. The fault was in the wrong field, so the guard's answer said nothing
  about the defect the case claimed to be testing.
- **loghawk, the tracked-symlink case.** The case staged a symlink with `git add`, which records mode
  120000 only if the filesystem can actually create one. On a runner without that privilege `git add`
  records a regular file, `check_tracked_symlinks` correctly says ok, and the case is wrong to expect
  a failure. The same job was green at one head and red at the next with no relevant change between
  them: runner-sensitive, not commit-sensitive, and nothing in the output said so.
- **the general form.** Any case that plants a fault through a convenience command inherits that
  command's behaviour on that machine.

The rule, in three parts:

1. **Plant in the field the guard reads.** The index, not the worktree, when the guard reads
   `git ls-files`. The mode, not the content, when the guard reads the mode. The workflow's `run:`
   text, not its file body, when the guard greps the workflow.
2. **Plant through a mechanism the runner cannot silently downgrade.** `git update-index --add
   --cacheinfo 120000,<blob>,path` writes the index entry the case means; `git add` writes whatever
   the filesystem managed.
3. **Assert the plant landed before asserting the guard refused.** `git ls-files -s` reports mode
   120000, or the case aborts saying the plant did not take. Without this step a case that degrades
   into "the fault was never planted" reports as "the guard passed", which is the most expensive
   false green there is: it looks like coverage.

## A check the lane does not run catches the work after it is offered (2027-01-02)

Two instances, one night, same repository.

- `bench/render_measurements.py` has a `--check` mode, and nothing in the gate list the sakshi lane
  runs locally invoked it. Three prose patches went into the generated page, the lane's local run
  passed, and the CI guards job rejected all three. Fixed from CI inward (8da1556) and, independently
  and the same night, from the lane outward in its own patch - one hole found from both directions.
- `scripts/check_decoder_equivalence.py` moves whenever the analysis output moves. A patch that added
  a capability to the analyzer carried no re-record, the lane's local run did not include that guard,
  and the fast gate caught it after the patch was offered.

The rule: every repository with a generator needs that generator's `--check` in the gate list the
**lane** runs, not only in CI, because the lane's list is what decides whether a patch is offered at
all. A check that exists only in CI catches the work after it is done rather than before. And a
generator with no `--check` registered anywhere - not in the lane's list, not in a workflow - is
itself a finding: it means the generated file is the only copy of its own truth.

## One commit's matrix is not the batch's matrix (2027-01-02)

Only the head of a push gets a run. So, in one night:

- a mid-batch commit carried a red fast gate (`cb11c38`, sakshi) while the head `234ff1e` was green,
  because the re-record that fixed it came after it in the same batch;
- earlier, a red at a push's head belonged to a commit two steps earlier in the batch, and the report
  that read it named a guard rather than the commit that broke it.

Read the head's matrix for the verdict on the batch. When a red names a guard rather than a change,
bisect inside the batch before believing either end of it. And when reporting an intermediate commit,
say that it is intermediate: a single commit's matrix read in isolation says the opposite of the
truth about the batch it belongs to.
