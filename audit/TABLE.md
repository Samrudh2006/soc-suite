# Use-now audit table

**15 of 15 at one click.** Every row was clicked in a real browser on 29 and
30 December and produced a result value that was not on the page before it.

**9 rows have a proven pair** - two different inputs through the same entry
point, two different results, and the input's own name in what came back:
anveshana, chainfish, dangle, dastavej, ioctrace, kapala, loghawk, overmatch,
soc-suite.

**6 rows take no input through the link**, so the two-input property cannot be
shown there at all: beaconhunter, keyhawk, PhishScope, sakshi, shruti, vajra.
Each row below records the reason.

Last full pass: 30 December 2026, 08:18 to 08:23 IST (all fifteen, shruti
separately at 5.5 s from the click). Measured by clicking the
live page; shruti measured separately because of its 40 MB first load.

**What CI runs, and what it does not.** The CI job runs the self-test below - three
fixture pages, three states - and nothing else here. The fifteen-row table is a manual
pass against the live pages, run when the pages or the harness change and recorded above
with its date. A green build says the harness can still tell its three states apart; it
does not say the fifteen rows are still true.

Rules the table is measured against:
1. A row passes only if the page changes after the click and a result VALUE
   appears that was not on the page before. A control that scrolls to a panel
   which was already there is not a Use now.
2. The result must be a value, not the word: a score out of 100, "FOUND n",
   "NO SIGNAL n", "findings n", "n events", "INC-...", "MALICIOUS (n",
   "VERDICT intact|altered|candidate", a word error rate. Prose does not count.
3. A control is identified by where it is and how big it is, not by text order.
   Every row records the element's tag, its own href, its pixel area and the
   heading of the section it sits in.
4. Where a link takes an input, the input must appear in what came back, and two
   different inputs must give two different results. Where the link takes no
   input, the row says "not testable through the link" rather than passing.
5. The harness has three states, never two. PASS is a value it saw appear.
   FAIL is a positive observation about the page: the click changed nothing at
   all. COULD NOT READ means the page moved but nothing value-shaped was
   recognised - that is a statement about the tool, not a verdict on the page,
   and it is never reported as a failure. Six false WEAK verdicts in one night
   came from collapsing the third state into the second.

## The table

| project | element clicked | link names input | one click | pair |
|---|---|---|---|---|
| anveshana | BUTTON "Use now" (hero, area 4331, no href) | no, runs its worked example | PASS: FOUND 4 address records | PASS via ?subject=: github.com gave 1 address record and 8 name servers; example.com gave 4 and 2 |
| beaconhunter | A ./demo/?sample (area 3240) | names the sample | PASS: findings 1, "computed in this tab, just now" | not testable through the link |
| chainfish | A ./console.html?run=1 (area 14539) | no | PASS: MALICIOUS 100/100, 6 findings | PASS via ?sample=: malicious gave MALICIOUS 100/100; legit gave 8/100 with 3 findings |
| dangle | A ?run=1&i=dangle-nfott6n9oi1u.herokuapp.com (area 3402) | yes | PASS: verdict candidate | PASS: github.io gave 185.199.110.153 and 185.199.108.153; wikipedia.org gave 208.80.153.224 |
| dastavej | BUTTON "Use now: change one byte, then check" (area 11567) | no href | PASS: Verdict altered, DSV-001 | the two buttons are the pair: check gives Verdict intact, tamper gives Verdict altered |
| ioctrace | A ?run=1&i=8.8.8.8 (area 4291) | yes | PASS: NO SIGNAL 0/100 | PASS: 8.8.8.8 gave AS15169 Google LLC with 8.8.8.0/8.8.8.255; example.com gave Cloudflare 104.20.23.154 and 172.66.147.243 |
| kapala | A ?run=1&trace=examples/sample-trace.jsonl (area 4459) | yes | PASS: 10 events, 18 rules, 7 findings, 2.3 s | PASS: sample-trace gave 7 findings; quiet-trace gave 12 events and 0 findings |
| keyhawk | A ?run=1 (area 4331) | no | PASS: FINDINGS 2, CRITICAL 2 | not testable through the link |
| loghawk | A ?run=1 (area 4425) | no | PASS: 300 events, 4 alerts, 2 incidents | PASS via ?sample= with names: openssh gave 300 events, 4 alerts, 2 incidents; suricata gave 5 events, 5 alerts, 2 incidents |
| overmatch | A ./console.html?run=1 | names the run | PASS: lints on arrival | PASS via ?example=: weak gave 87/100 SEVERE; strong gave 0/100 LOW with 0 findings |
| PhishScope | A ?run=1 (area 3402) | no | PASS: MALICIOUS huntington-bank-phish | not testable through the link |
| sakshi | A ?run=1 (area 3455) | no | PASS: FINDINGS 1 | not testable through the link |
| shruti | BUTTON "Run whisper-tiny on the committed clip" | no href | PASS: 0.0667 WER, 1/15 wrong, 1.92 s decode, "computed in this tab, just now"; 95 s cold on the 40 MB first load, 4.0 s warm | not applicable, one committed clip |
| soc-suite | A ?sample=loghawk (area 4291) | yes | PASS: 300 events, 4 alerts, INC-0001 P2 62 | PASS: loghawk gave 300 events, 4 alerts; phishscope gave malicious, score 100 |
| vajra | A ?replay=1 (area 7402) | no, the link takes only the literal 1 | PASS in 1.0 s: figures 50 attacks, 26 confirmed, 1 unstable, 52.0% bypass, status "replay of qwen2.5-0.5b-bare - every verdict matches - file in 0.1s, result in 0.3s" | not testable through the link: the console reads ?replay only when it equals "1", and the run file is picked from a list built from the repo's summary.json or from a local file the visitor supplies |

Time from click to a new result value in the last pass, in milliseconds:
anveshana 1012, beaconhunter 1014, chainfish 2156, dangle 3538, dastavej 1010,
ioctrace 1005, kapala 1998, keyhawk 3300, loghawk 2273, overmatch 1007,
PhishScope 2805, sakshi 4497, soc-suite 4027. shruti 4000 warm; 95000 on the
first use, when the 40 MB model is downloaded, which is a cost and not a defect.

## Known limits of this measure

- loghawk's parameters take sample NAMES, not indexes: ?sample=0 and ?sample=1
  were ignored and returned identical runs, and so was ?sample=hdfs, which is
  apparently not a sample name. openssh and suricata work and differ.
- vajra does not take a run file in the URL at all: the console reads ?replay
  only when it equals "1". An earlier PARTIAL row here was my own bad
  parameter, not a defect. The run file comes from a list built from the repo's
  summary.json, or from a local file picker that the page labels as the
  visitor's own; there is no URL that makes a stranger's file display as
  vajra's published result.
- A pair is not scoreable when the input's own name is too short or too common
  to be evidence. The check now refuses those and says "not testable with this
  input" instead of passing.
- The harness takes three signals now: a new short element text, a new value
  anywhere in the body text, and a change in a dedicated figure element
  (<b id="f-pub">52.0%</b> and friends). Each was added because the previous
  set produced a false WEAK: element texts on anveshana and keyhawk, body diff
  on kapala, bare figure numbers on vajra. Anything still unrecognised is
  reported as COULD NOT READ, not as a failure.
- vajra prints its recount as bare numbers in dedicated elements - 50, 26, 1,
  52.0% in <b id="f-pub"> and friends - which no value-shaped regex can tell
  from a stray digit. The harness now fingerprints those elements separately
  and vajra passes in 1.0 s. The earlier WEAK rows on vajra were this, not a
  slow summary.json fetch: on 30 December at 08:22 both fetches returned 200
  and the status line read "file in 0.1s, result in 0.3s" while the harness
  still said WEAK.
- loghawk's numbers changed between passes (300 events, 4 alerts at 00:52;
  49,144 requests and 39,339 events at 01:30), so its sample set moved. Both
  were real results.

## Self-test: the three states are reachable

The third state exists for a page nobody has written yet, so it is proved by
three fixture pages in `selftest/`, not by the absence of failures on today's
set. Run:

    python3 -m http.server 8899 --directory audit/selftest &
    SWEEP_DEADLINE_MS=5000 node audit/harness.mjs '[
      ["http://127.0.0.1:8899/pass.html","use now",3000],
      ["http://127.0.0.1:8899/fail.html","use now",3000],
      ["http://127.0.0.1:8899/unreadable.html","use now",3000]]'

Result on 30 December 2026, 08:27 IST:

    pass.html        PASS
    fail.html        FAIL (the click changed nothing - anchor only)
    unreadable.html  COULD NOT READ (page changed, no value recognised)

`unreadable.html` changes the page on click and prints a value in a shape no
signal recognises, which is exactly the page the third state is for. If a
future change to the harness makes it return PASS or FAIL for that fixture,
the state has been collapsed and the report is two states wearing three labels.

Re-run this self-test whenever the harness changes, and once a month: if
COULD NOT READ has not fired in a month on real pages, that is ambiguous
between every page being readable and the branch being dead, and the fixture is
what tells the two apart.

## Files

- `audit/harness.mjs` - one-click check: candidates with href/area/section, click the
  largest visible match, poll until a new result value appears.
- `audit/pairs.mjs` - two-input check: same entry point, two inputs, the input must be
  named in what came back.
- `audit/sweepdiff.mjs`, `audit/console_arrive.mjs` - earlier single-shot checks, kept
  because they answer different questions (body diff, and what a console shows on
  arrival with nothing pressed).
- `audit/selftest/pass.html`, `fail.html`, `unreadable.html` - the three states, one
  fixture each, served over http rather than opened as `file://` so the harness sees the
  same kind of page it audits.
- `audit/selftest/assert_states.mjs` - runs the three fixtures through the harness and
  exits non-zero unless it gets PASS, FAIL and COULD NOT READ, one from each. This is what
  CI runs.
- `audit/package.json` - `playwright-core`, which drives the Chrome already on the
  machine; no browser download.

Every path above is relative to the repository root, because `/workspace` does not exist in
CI.
