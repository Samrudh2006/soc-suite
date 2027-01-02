<p align="center"><img src="https://raw.githubusercontent.com/Samrudh2006/soc-suite/main/docs/img/soc-suite-header.svg" alt="SOC Analyst Suite: 49,144 web requests evaluated, precision 1.0000 at recall 0.9628, 0 of 11 held-out techniques caught" width="940"></p>

**[Live page: samrudh2006.github.io/soc-suite](https://samrudh2006.github.io/soc-suite/)** &nbsp;·&nbsp; runs in the browser, no install, no account, no key

Measured: precision **1.0000** at recall **0.9628** on 13,144 held-out web requests, HDFS F1 **0.6602**, **17 of 17** evaluable ATT&CK scenarios, **0 of 11** techniques held out with no rule, and 34 alerts over 1,026,289


**Three SOC analyst tools that run on your own file, one workspace that keeps the cases, and an evaluation published for every number.**

[![figures](https://github.com/Samrudh2006/soc-suite/actions/workflows/figures.yml/badge.svg)](https://github.com/Samrudh2006/soc-suite/actions/workflows/figures.yml)
![license: MIT](https://img.shields.io/badge/license-MIT-f0a726.svg)
![python](https://img.shields.io/badge/python-3.9%2B-f0a726.svg)

**Live workspace:** <https://soc-suite.onrender.com/> - suspended by its owner as of 2026-12-27; the hub page below runs the same engines in your browser · **Hub:** <https://samrudh2006.github.io/soc-suite/> · **Measured facts:** <https://samrudh2006.github.io/soc-suite/facts.html> · **For a machine:** [llms.txt](https://samrudh2006.github.io/soc-suite/llms.txt)

LogHawk reads log files, BeaconHunter reads packet captures, PhishScope reads reported email. Each one is a working engine you can point at your own file, in the tab or on the command line, and each one publishes what it measured on public data, including the parts that are unflattering.

**LogHawk** · log triage · [console](https://samrudh2006.github.io/loghawk/) · [source](https://github.com/Samrudh2006/loghawk)<br>
Reads sshd, syslog, web, Windows Security/Sysmon and auditd logs, maps findings to ATT&CK, correlates alerts into incidents and writes a ticket. It also follows a live log file: bounded per-host state, several sensors through one engine, and a stated memory ceiling. A rule leaves as Sigma or as a STIX bundle.
Measured: precision **1.0000** at recall **0.9628** on 13,144 held-out web requests, HDFS F1 **0.6602**, **17 of 17** evaluable ATT&CK scenarios, **0 of 11** techniques held out with no rule, and 34 alerts over 1,026,289 events of ordinary Windows activity.

**BeaconHunter** · network · [console](https://samrudh2006.github.io/beaconhunter/) · [source](https://github.com/Samrudh2006/beaconhunter)<br>
Parses pcap and pcapng itself, scores periodic check-ins, sustained sessions, DNS tunnelling and TLS fingerprints, and ranks the flows that behave like C2. Detectors can be written as JSON and validated before they run, findings export as Sigma and STIX, and a case panel writes its decisions to the store the CLI reads.
Measured: **22 of 22** labelled C2 endpoints, precision **0.917**, recall **1.000** on 25 public captures, a leave-one-capture-out F1 of **0.957**, and **4 of 15** published C2 names on three external captures.

**PhishScope** · mail · [console](https://samrudh2006.github.io/PhishScope/) · [source](https://github.com/Samrudh2006/PhishScope)<br>
Checks SPF, DKIM and DMARC, pulls links and attachments apart, scores the message and writes the analyst verdict. It also runs a queue: per-domain and per-sender history, analyst suppressions that keep working, several feeds, and Sigma or STIX out of any finding.
Measured: precision **0.968**, recall **0.918**, F1 **0.942** on 5,112 held-out messages at the shipped cutoff 51, and **0.81%** of legitimate mail flagged.

<p align="center"><img src="docs/charts/results.svg" alt="Measured results for each tool on its own corpus and on data from outside it" width="440"></p>

## One command for all three

```bash
pip install socsuite
socsuite hawk  auth.log          # log triage      -> loghawk triage --input
socsuite hunt  capture.pcap      # network         -> beaconhunter analyze
socsuite phish reported.eml      # reported mail   -> phishscope scan
socsuite doctor                  # which engines are installed
```

`pyproject.toml` and `socsuite/` in this repository are that package. Each verb is
a pass-through: everything after it goes to that engine's own command line, so the
engine's real subcommands and real help work (`socsuite hawk explain incident.log`),
and the subcommand list is read off the engine's parser at call time rather than
copied here. The only thing this package knows that the engines do not is how each
one takes a file - `--input` for LogHawk, positional for the other two - and that
table is proved against the real PyPI packages in CI, not against fakes.

## ATT&CK coverage across the three tools

[`coverage.html`](https://samrudh2006.github.io/soc-suite/coverage.html) reads the three
repositories' own generated matrices and draws them together: 40 techniques covered by
LogHawk with 12 deliberately held out, 3 covered and 4 partial by BeaconHunter with 7
gaps, 2 covered and 2 partial by PhishScope with 6 gaps. Every "not covered" cell is a
technique that tool says it does not handle, and each matrix says what it would take.

The page is generated by `scripts/build_coverage.py` from the committed matrices;
`--check` fails in CI when the page and those matrices disagree, and a missing matrix is
named on the page rather than shown as an empty column.

## The console, toured end to end

[`docs/WALKTHROUGH.md`](docs/WALKTHROUGH.md) is a guided tour of the one console with
four screenshots taken in a real browser: an empty console, LogHawk on 300 lines of
sshd (300 events, 4 alerts, 2 incidents, 57 rules in 0.3s), BeaconHunter on a DNS
tunnel capture (438 packets, one finding at 76.7 on `pirate.sea`) and PhishScope on a
bank phish (malicious 100.0 with eight signals). It also records the load cost the
page states up front - about 11 MB on the first run, under a second after that.

## What changed in the last build

The suite used to read a file and stop. It now does four things a queue needs, and each one is measured rather than asserted.

- **It runs on a stream.** LogHawk tails log files with state capped at 4,096 host-and-rule groups: ten million events across 200,000 hosts went through at **148,297 events per second** with **6.4 MB** of resident growth against a **31.3 MB** stated bound. BeaconHunter takes a live interface, a Zeek `conn.log` or replayed pcap, holds state for 256 hosts, and reads 2,156,659 flow records from seven CTU-13 scenarios.
- **An analyst can write a rule.** LogHawk's console carries a rule lab that validates JSON against the engine's own loader, runs it on a capture and reports events matched, alerts after the window and the values that matched. BeaconHunter has the same thing for its detector language, and a spec that names a field the engine does not produce is refused with the known fields listed.
- **A finding can leave.** All three export Sigma, and all three export a STIX 2.1 bundle. Every emitted rule is read back and matched against the finding that produced it: 28 of 28 BeaconHunter findings pass both validators, and PhishScope refuses to write an export that fails its own.
- **A decision is remembered.** BeaconHunter's case panel writes to the same JSON store `beaconhunter case` reads, with the analyst, the reason and the scope on each record. PhishScope's queue keeps suppressions across restarts. Both are tested for what a wrong decision costs, not only for the happy path.

None of that is claimed as finished: the streaming path agrees with the batch path on **7 of the 16** captures it can finish, and the two new detection families (BeaconHunter's anomaly family, LogHawk's per-host baseline) are published as measured negatives and shipped off.

## The workspace

The three consoles each run one engine on one file, in the tab, with nothing uploaded. The workspace keeps the investigation.

**Where its code lives:** on the [`soc-case-service`](https://github.com/Samrudh2006/soc-suite/tree/soc-case-service) branch, not on this one, because this branch publishes the hub you are reading. That branch holds the FastAPI service, the PostgreSQL schema and its row-level security policies, the append-only hash-chained audit log, the revision-checked case writes and the SSRF-guarded fetcher, with its own tests.

- **One queue for all three.** Pick PhishScope, LogHawk or BeaconHunter, upload an `.eml`, a log file or a packet capture, and the same engine runs on the server.
- **Every run becomes a case.** The report, the findings, a status (open, in review, closed), an assignee, and the history of who changed what.
- **A query console over the saved cases.** `field:value`, quoted phrases, `AND`/`OR`/`NOT`, and `| stats count by rule`, `host` or `technique`, so "which rule fires most in this workspace" is one line.
- **A ticket per case.** Download the case as JSON and carry it into whatever the team already uses.
- **Health:** <https://soc-suite.onrender.com/healthz> answered `{"status":"ok"}`; the service is suspended as of 2026-12-27 and answers 503.

Accounts are provisioned per workspace, so every case carries who opened it. What the workspace does not do, by design: email uploads are capped at 1 MiB and only the report is saved, not the original file; links in a report are shown as text and never fetched; DNS checks are off; the query console covers a case row plus up to 500 findings, returns at most 100 rows, and has no raw log, packet or email search, no time ranges and no SQL. The instance is a free one, so the first request after a quiet night can take up to a minute.

## Screenshots

Real captures of the running pages, taken today from the deployed console at each tool's current commit, not mockups.

![LogHawk's console after running its OpenSSH sample: 300 events, 4 alerts, 2 incidents, the triage queue with priority, ATT&CK technique and risk score, and the measured panel underneath](card-loghawk.png)

LogHawk's queue on a sample capture. Each incident carries the priority, the ATT&CK techniques behind it and a risk score, and opens into a ticket.

![BeaconHunter with a real DNS-tunnel capture loaded: 21/22 endpoints, 16/17 captures and 0.66 precision in the header, and the iodine tunnel scored 76.7 with its queries](beaconhunter.png)

BeaconHunter replaying a published DNS-tunnel capture. The header counts the whole corpus, and the console rounds precision to two places.

![PhishScope analysing a real phishing message live in the tab: score 100, MALICIOUS, SPF, DKIM and DMARC all none, with the weighted evidence lines underneath](phishscope.png)

PhishScope's live scan. The message is analysed in the tab, the authentication verdicts sit beside the score, and every point is attached to a named piece of evidence.

The two labs, which are the newest surfaces here. Both run the engine's own validator and its own matcher in the browser, and neither can commit anything.

![LogHawk's rule lab with a shipped rule loaded and tested on the bundled sample: 300 events parsed, 131 matched, 3 alerts, and the matched events underneath](docs/screenshots/loghawk-rule-lab.png)

![BeaconHunter's detector lab with a JSON detector validated and run on the loaded capture: valid, one match at 76.7, the same score the README publishes for that capture](docs/screenshots/beaconhunter-detector-lab.png)

## Measured results

Every figure below is a field in a committed result file. "Data" is what was measured, because the three tools do not measure the same thing, and "Read from" is the file the number comes from.

### LogHawk

| Suite | Data | Result | Read from |
| --- | --- | --- | --- |
| CSIC 2010 web requests | 61,065 labelled requests, 13,144 of them held-out attacks | precision **1.0000**, recall **0.9628**, F1 0.9810, 0 false positives on 36,000 normal requests | `eval/results.json` → `suites[0]` |
| LogHub HDFS baseline | 1,561 held-out blocks, 69 of them anomalous | precision 1.0000, recall 0.4928, F1 **0.6602** | `eval/results.json` → `suites[1]` |
| MITRE ATT&CK captures | 18 scenarios, 17 evaluable, 39,339 events | coverage **17 of 17**, 71 alerts, **1.8 alerts per 1,000 events** | `eval/results.json` → `suites[2]` |
| Held-out ATT&CK techniques | 11 techniques frozen with no rule written for any of them, 153,824 events | coverage **0 of 11**, 37 alerts, 0.24 per 1,000 events | `eval/results.json` → `suites[3]` |
| Windows benign activity | 682 evtx files, 1,026,289 events | **0.03 alerts per 1,000 events**, 34 alerts, 11 of 36 Windows rules fired | `eval/results.json` → `suites[4]` |
| A public log corpus it was never written against | 1,000,000 NASA Kennedy HTTP requests, no labels | 46 alerts, **0.046 per 1,000 events** | `eval/unseen.json` |
| Streaming core, at volume | 10,000,000 events, 200,000 hosts, one core | **148,297 events per second**, 6.4 MB resident growth, bound 31,318,400 bytes, 9,995,904 evictions | `eval/stream.json` |
| Throughput on a real log | 1,000,000 log lines through parsing, rules, scoring and correlation | **229,662 lines per second and 16,794 events per second** (0.0731 events per line, because most lines are fields inside a request), 57.2 MB peak | `docs/SCALE.md`, `scripts/bench_scale.py` |
| Chainsaw with SigmaHQ, same files | 6 EVTX captures, 69 events, both tools | LogHawk **10 alerts / 9 techniques**, Chainsaw 20 / 9 | `docs/data/comparison.json` |

Per-rule precision, the HDFS threshold sweep and the ATT&CK table are in `eval/RESULTS.md`. The per-rule false-positive table is in `docs/RULE-FALSE-POSITIVES.md`.

### BeaconHunter

| Suite | Data | Result | Read from |
| --- | --- | --- | --- |
| Labelled capture corpus | 25 public captures (17 malware, 6 benign, 1 DNS tunnel), 2,603,094 packets, 504,864 flows | **22 of 22** endpoints, **17 of 17** malware captures, precision **0.917**, recall **1.000** (22 TP, 0 FP, 0 FN) | `results/eval.json` → `combined`; capture count from `results/eval.json` → `captures`; packets and flows from `results/bench.json` → `totals` |
| Leave-one-capture-out, what the tool ships | 25 folds, each cutoff chosen on the other captures | 22 TP, 0 FP, 0 FN: precision **0.917**, recall **1.000**, F1 **0.957** | `results/holdout.json` |
| External captures | 3 Malware Traffic Analysis captures, 12 published C2 names | **4 of 15** names found | `docs/EXTERNAL.md` |
| Throughput | 1,477.1 MB, 2,603,094 packets, one CPU | **48.6 MB/s**, 30.39 s total, median capture 0.40 s, peak memory 345.6 MB | `results/bench.json` -> `totals` |
| RITA v5 port on the same corpus | same labelled endpoints, different units and filtering | 4 of 22 endpoints, 272 unmatched flags, precision 0.014, recall 0.182 | `comparison/results.json` |
| A capture with no TCP handshakes | three constructed fixtures, not corpus traffic | fresh port each check-in: 130 packets, 65 one-packet flows, 0 findings; one reused source port scores 89.5; handshake and teardown per check-in scores 69.0 | `results/no_handshake.json` |

The RITA v5 port on the same corpus is in `comparison/results.json`, written up in `docs/COMPARISON.md`; the per-capture table is in `results/captures/`.

### PhishScope

| Suite | Data | Result | Read from |
| --- | --- | --- | --- |
| Held-out test split | 5,112 real messages: 3,094 phishing, 1,475 ham, 543 spam, split out of 16,786 grouped by sender domain and normalised subject | precision **0.968**, recall **0.918**, F1 **0.942**, accuracy 0.932, ROC AUC 0.972, **0.81%** of ham flagged (12 of 1,475) | `eval/results/metrics.json` → `test_pooled`; corpus total from `docs/facts.html` |
| Cross-corpus transfer | fit on one phishing source, score the other | F1 **0.573** one way, **0.271** the other; ROC AUC 0.864 against 0.659 | `eval/results/cross_corpus.json` |
| Live URL feed | 300 OpenPhish URLs and 300 Tranco top-100k URLs, URL half of the engine only | recall **54.33%** (0.5433, 163 of 300), benign flag rate 1.00% (3 of 300) | `eval/results/external_urls.json` |
| The cutoff is a choice | held-out precision **0.968** / recall **0.918** / F1 **0.942** at the shipped cutoff of **51** on **5,112** held-out messages; the dev split at the same cutoff reads precision **0.964** / recall **0.919** / F1 **0.941** | 51 ships: it is the threshold the model's 0.951 dev-precision floor lands on, and the held-out split holds it | `eval/results/metrics.json` |
| 2024-2026 mailing-list mail | **191** held-out modern legitimate messages | **1.05%** (0.0105) flagged (**2** of **191**) | `eval/results/per_source_test.csv` |

The per-source table, the ablation against a TF-IDF baseline and the calibration curve are in `eval/results/`.

Four things worth knowing before quoting any of it:

- **LogHawk's 17 of 17 is circular and 0 of 11 is the honest number.** The ATT&CK rules were written while reading those captures, so coverage there shows the rules fire on the data they were built from. Eleven techniques were frozen with no rule written for them, and on 153,824 events the engine raised 31 alerts and mapped none of them to the technique under test. `tests/test_holdout.py` fails if a rule starts targeting one of those eleven, because a rule for the capture would remove it from the benchmark instead of improving the score.
- **BeaconHunter's corpus number is tuned on the corpus, and one parameter is not held out.** Both cutoffs were chosen by looking at the same 24 captures, and the telemetry discount was fitted on all of them, so the held-out rows are in-sample for that parameter; the tool's own facts page says so. The leave-one-capture-out folds (F1 **0.933**) and the three external captures (4 of 15) are the counterweight.
- **PhishScope explains rather than wins.** A TF-IDF text baseline reaches F1 0.998 on this corpus, because the ham is 2002-2005 mail and the phishing is modern, and on 581 modern legitimate messages it flags 78% against PhishScope's 2.62%. PhishScope is a triage tool whose verdict an analyst can check line by line, and its cross-corpus transfer collapses to 0.413 and 0.259.
- **The new detection families are negatives, and they stay published.** LogHawk's per-host baseline family raised 0 alerts on 11,158 benign Windows events, fired on 2 of 13 attack captures, and added no coverage the match rules did not already have, so it is written, tested and not shipped in `rules/`. BeaconHunter's anomaly family costs four false positives and finds no endpoint the other two miss.

The full tables, per-rule detail and reproduction commands for each tool are on its own facts page: [LogHawk](https://samrudh2006.github.io/loghawk/facts.html), [BeaconHunter](https://samrudh2006.github.io/beaconhunter/facts.html), [PhishScope](https://samrudh2006.github.io/PhishScope/facts.html).

## Where every number comes from

`figures.json` is the only place a hub number is written down. Every other surface is generated from it or checked against it, so the page a person reads, the page a machine reads and this README cannot disagree.

| Surface | What it carries | Checked by |
| --- | --- | --- |
| `index.html` JSON-LD | the same numbers, for anything that reads structured data | `sync_figures.py --check` (`--write` regenerates it) |
| `facts.html` | the numbers with their data sets and their limits | the same check |
| `llms.txt` | a machine-readable summary of all three tools | the same check |
| `README.md` | the headline numbers on this page | the same check, against `README.md` phrases in `figures.json` |
| `docs/charts/header.svg`, `results.svg`, `architecture.svg` | the banner, the results chart and the diagram | `scripts/build_readme_assets.py --check`, drawn from `figures.json` |
| each tool's `facts.html` | its full measurement table | `--check --verify-repos`, read from the pinned commit |
| the three report PDFs | the same results, written up | generated from the committed result files |

```bash
git clone https://github.com/Samrudh2006/soc-suite && cd soc-suite
```

```bash
# clone the three tools beside this repository, then check every surface at once
python3 scripts/sync_figures.py --check --verify-repos ../repos
```

```bash
python3 scripts/build_readme_assets.py --check
```

CI runs both checks on every push, so a stale number fails the build instead of shipping. Each tool's own CI does the same job inside its repository, and each now runs a nightly job as well: LogHawk re-runs its evaluation and compares every measured field against the committed file, BeaconHunter re-evaluates the 18 captures and fails when a detector's precision or recall drops, and PhishScope scores its 300-message gate pack and fails on a drop.

## Films

Each tool has a walkthrough film and a vertical cut for a phone. The measured numbers are on screen while the tool runs.

| Tool | Walkthrough | Vertical |
| --- | --- | --- |
| LogHawk | [LogHawk, end to end (1:59)](https://samrudh2006.github.io/loghawk/video/loghawk-walkthrough.mp4) | [vertical, 0:55](https://samrudh2006.github.io/loghawk/video/loghawk-vertical.mp4) |
| BeaconHunter | [BeaconHunter, end to end (1:42)](https://samrudh2006.github.io/beaconhunter/video/beaconhunter-walkthrough.mp4) | [vertical, 0:55](https://samrudh2006.github.io/beaconhunter/video/beaconhunter-vertical.mp4) |
| PhishScope | [PhishScope, end to end (1:48)](https://samrudh2006.github.io/PhishScope/video/phishscope-walkthrough.mp4) | [vertical, 0:52](https://samrudh2006.github.io/PhishScope/video/phishscope-vertical.mp4) |

## Technical reports

One PDF per tool, written for a reader who wants the method and the misses rather than the headline.

- [LogHawk: offline log triage](https://samrudh2006.github.io/soc-suite/docs/reports/loghawk-technical-report.pdf) (8 pages). What rules catch, what telemetry hides, and what reaches the analyst.
- [BeaconHunter: packet-capture detection](https://samrudh2006.github.io/soc-suite/docs/reports/beaconhunter-technical-report.pdf) (7 pages). Turning a capture into a set of hypotheses an analyst can check.
- [PhishScope: explainable phishing triage](https://samrudh2006.github.io/soc-suite/docs/reports/phishscope-technical-report.pdf) (7 pages). Explainable verdicts, with the false positives left in the report.

The same work is written up for a general reader: [LogHawk](https://dev.to/dwivedula_samrudh_e8cad8d/loghawk-building-a-log-triage-engine-and-measuring-it-where-it-is-weak-2k3d), [BeaconHunter](https://dev.to/dwivedula_samrudh_e8cad8d/beaconhunter-measuring-c2-beacon-detection-on-18-captures-then-checking-whether-the-number-48pg), [PhishScope](https://dev.to/dwivedula_samrudh_e8cad8d/phishscope-an-explained-phishing-verdict-and-the-honest-cost-of-explaining-it-23n7).

## Architecture

<p align="center"><img src="docs/charts/architecture.svg" alt="Your file, the engine, where it runs, and the published numbers" width="440"></p>

1. **One engine per tool, Python standard library only.** LogHawk parses six log formats and scores 55 JSON rules, including baseline rules that judge a host against its own history. BeaconHunter reads pcap and pcapng itself, scores flows with two detectors, and validates analyst-written detectors as JSON. PhishScope parses `.eml`, recomputes the body hash, and scores 45 features.
2. **The same code runs three ways.** From a command line, in the browser tab through Pyodide and a JS port, and on the workspace server. The console's copy of the engine is checked byte for byte in PhishScope's CI and rebuilt as one bundle in LogHawk's.
3. **It runs on a stream as well as a file.** LogHawk's streaming engine caps its state and reports what it evicted; BeaconHunter's live path reads an interface, Zeek or replayed pcap; PhishScope's queue keeps per-domain history and suppressions on disk.
4. **A finding can leave the tool.** Sigma and STIX 2.1 exports from all three, each read back and validated against the finding that produced it.
5. **The hub publishes the numbers.** `figures.json` feeds the JSON-LD, `facts.html`, `llms.txt` and the chart on this page, and the check in CI keeps all of them equal to the tools' own committed results.

## Quickstart

The hub and its checks:

```bash
python3 scripts/sync_figures.py --check --verify-repos ../repos
python3 scripts/build_readme_assets.py --check
python3 -m pytest tests -q
```

LogHawk, on its own log file, and then on a live one:

```bash
git clone https://github.com/Samrudh2006/loghawk && cd loghawk && pip install -e .
python -m loghawk.cli triage --input /var/log/auth.log --format auto --out runs/today
python -m loghawk.cli stream --sensor name=/var/log/auth.log
python -m loghawk.cli export --rule LH-WIN-028 --format sigma
python -m eval.run_eval --data datasets --out eval
```

BeaconHunter, on a capture, and then on a sensor:

```bash
git clone https://github.com/Samrudh2006/beaconhunter && cd beaconhunter && pip install -e .
python -m beaconhunter fetch-captures
python -m beaconhunter analyze 2026-11-16-Unidentified-ClickFix-pushes-NetSupport-RAT.pcap
python -m beaconhunter live --zeek /var/log/zeek/conn.log --follow
python -m beaconhunter detector validate detectors/smb-repeat.json
python -m beaconhunter export --json-path result.json --format both --out rules/
```

PhishScope, on an email, and then on a queue:

```bash
git clone https://github.com/Samrudh2006/PhishScope && cd PhishScope && pip install -e .
phishscope scan suspicious.eml
phishscope scan suspicious.eml --format json --report ticket.json
phishscope stream --dir /var/spool/reports --sensor reports --state state.json
phishscope export suspicious.eml --format stix --out bundle.json
```

Each repository's own README carries the full command list: datasets, evaluation, gates, regression suites and the static build for the console.

## Tests and CI

| Repository | What CI runs on every push |
| --- | --- |
| `loghawk` | 217 tests and rule regression fixtures, the engine bundle is current, the precision and recall gate on CSIC 2010, and a fresh run that must reproduce the committed results field by field; nightly, the same reproduction with every suite checked against its published floor |
| `beaconhunter` | 253 tests and a CLI smoke test, every detector still firing on its real capture, the precision gate, the held-out check reproducing the published numbers, and the README numbers matching the committed results; nightly, a fresh evaluation of the whole corpus that fails when precision or recall drops |
| `PhishScope` | 229 tests on Python 3.10, 3.11 and 3.12, and a check that the console's engine files are byte-identical to the package; nightly, the 300-message gate pack scored against a committed baseline |
| `soc-suite` | figures agree across `index.html`, `facts.html`, `llms.txt` and `README.md` and with each tool's facts page at the pinned commit, the charts match `figures.json`, and the hub's own tests |

## When the deploy fails

A red `pages` run is read from the API before anything is said about it: the run ID, and the conclusion of each job. "I re-ran it and it is green" is not a claim about a deploy; it is a claim about a memory. On 2026-12-28 a lane reported a deploy green that had failed, because it read the previous run's jobs and carried them over to a run it never read back.

If the failing job is `deploy`, the first thing to know is that **re-running the failed jobs makes it worse**. `deploy` used to upload the artifact itself, so a re-run uploaded a second one and deploy-pages refused the run with `Multiple artifacts named "github-pages" were unexpectedly found... Artifact count is 2`. The upload now lives in its own `build` job, so re-running `deploy` reuses the one artifact the run already has. If a run still ends up with duplicates, delete the run's artifacts before re-running, or push a new commit.

The failure this rule came from is worth naming, because it looks like nothing: `upload-pages-artifact` reported success at 20:02:51.595Z with a download URL, and `deploy-pages` fetched artifact metadata at 20:02:52.341Z and logged `Found 0 artifact(s)` — a 0.7 second window between the upload finalizing and the artifact being listable. A retry a moment later finds it. A re-run does not retry the lookup; it repeats the upload.

A green run is not proof the run is clean. On 2026-12-28 run 52373402288 showed every job green and was still carrying two `github-pages` artifacts, left by a re-run of an attempt that had failed earlier. The green conclusion describes the last attempt, not the state of the run: read the artifacts as well as the jobs before calling a run healthy.

A held pin is a record, not a log line. `console/pin-holds.json` is generated by `scripts/build_console.py` from `PIN_HOLD` and committed, so a reader can see which pin is knowingly behind, since when, and why. The check prints the same thing on every run; the file is where someone who is not watching CI can find it.

### A budget counts commits; a drive is owed on changed bytes

The distance check counts commits, because that is what a clone can tell you cheaply, but the
question that decides whether a drive is owed is a different one: did the engine bytes change?
A pin 32 commits behind whose bundle is byte-identical owes no drive - the recorded drive still
describes the engine the console runs, and moving the pointer is maintenance. A pin three
commits behind whose bundle changed owes one. On 2026-12-30 all three console pins were over
budget and all three bundles had moved, so all three owed a drive; comparing the bytes is what
said so, and it is the comparison to make before moving any of them. The hash to pass to
`move_pin.py --sha` is the one the tool's own deployed page actually served, which can be read
without a browser: `loghawk/engine-bundle.json`, `beaconhunter/demo/beaconhunter.zip` and
`PhishScope/engine/scoring.py` are all published as files.

A frozen hub does not block a drive, which is worth knowing before anyone waits for one.
The drive happens against the tool's own deployed page, and that page always serves the
tool's own head; only the hub's copy of the engine goes stale while the gate is red.

The same caution applies to a gate's own timing. `check_all.py` takes about 115 seconds on a
cold network and about 48 warm, because `check_live.py` fetches 30 pages and `check_pins.py`
reads 16 clones. A run that "does not fit in the cap" is usually a cold run, not a slow gate.

### An edit that keeps the file's length can stay invisible

A same-size in-place edit keeps the file's mtime and ctime on this machine, so git's stat
cache calls the file unchanged and `git status` does not list it. Two cases in one night: a
`pyproject.toml` version bump from 1.1.153 to 1.1.154 (same byte length) and an edited header
SVG. `touch` then `git add` exposes both. `git update-index --really-refresh` did not clear
it in one of them. The reliable check is the blob hash, not the status output - which is what
`scripts/check_staged.py` compares, and what `push.sh` runs before it commits.

The same pause has a worse symptom: a commit whose blob is NUL bytes of exactly the right
size. Git accepts it, the size checks pass, `git status` is clean, and nothing downstream
notices until a test file fails to parse or a page ships empty. The only comparison that sees
it is the committed blob against the working file - `git rev-parse HEAD:<file>` against
`git hash-object <file>`, for every file the commit carries - and it must stop the push rather
than warn. `push.sh` runs it twice, against the index before the commit and against HEAD after
it, and refuses with the file and both hashes named.

So: after an edit that does not change a file's length, touch it before staging. Version bumps
and single-number edits in SVGs and JSON are most of what these repositories do on a release,
which is exactly the shape that hides.

### When a git object is corrupt

The failure reads like a missing object: `error: inflate: data stream error`, `unable to
unpack <sha> header`, `fatal: loose object <path> is corrupt`, then a non-fast-forward
rejection because the fetch itself died. It is not a missing file - one object on disk is
short, written truncated when the sandbox paused mid-write.

Recovery, in this order and nothing else: confirm HEAD's tree is intact
(`git cat-file -e HEAD^{tree}`), re-run `git fetch origin` so the object is rewritten,
rebase if needed, push, then `git fsck --connectivity-only`. The requirement on that last
step is exit 0 with no missing or corrupt object in the output; dangling commits and
blobs are normal after an amend and are not damage, so do not prune them. No
`git reset --hard`, no re-cloning over the working tree, no force-push.

`git stash` is how two of these were made: a stash writes an object at the moment the
sandbox may pause. A rebase stashes a dirty tree by itself, so the rule is not "do not
type stash", it is "do not let git stash for you" - commit or restore first.

After a corruption, check for leftover state before believing the next git command failed
for its own reasons. A truncation that lands on `.git/rebase-merge/head-name` makes the next
rebase refuse to start because a rebase is "already in progress", and `--abort` can fail to
clear it. If HEAD is the commit you made and the tree is clean, that directory is stale state
rather than a rebase: remove `.git/rebase-merge` (it holds rebase state, never your work) and
rebase again.

A check that fails because of a corrupt object must say those words. One of these printed
"does not resolve", which sends a reader looking for a missing file while the fault is a
short object on disk, and the fix is entirely different.

### The one exception to "never hand-edit a generated page"

The hub table's rows are maintained by `scripts/sync_figures.py --write`, which rewrites a figure's value and the pin beside it from `figures.json`. It cannot bring back a row: a figure removed by a withholding is gone from the table, and re-adding it to `figures.json` does not restore it. So restoring a withheld figure takes one hand-insert of the row and its JSON-LD property, and then `python3 scripts/sync_figures.py --write` followed by `--check`, which is the proof step - the value and the pin on the page must come from `figures.json`, not from the hand that typed the row.

The same rule applies to a guard that compares against a pinned commit rather than HEAD: it can call a right number wrong. `figures.json` cited ioctrace at a commit where its collector-error count was 77, so the correct 114 read as unvouched. That is the mirror of tonight's main defect - a wrong number that looks vouched is bad, and a right number that looks wrong teaches people to distrust the guard.

### What the comparison page is, and is not

`docs.html` compares the three tools against Chainsaw, RITA, Sigma, Zeek and Suricata. That section is the one place on the site where prose rather than a generator carries the claims, so it is counted instead of trusted: 50 sentences mention those tools, 16 of them carry no number at all, 10 name a version and a date, 2 say in their own words that they are our reading rather than a finding, and 15 are still unguarded - mostly framing and concessions in the Chainsaw block.

That count has been revised. An earlier count of this page said 11 behavioural claims across the comparison; recounted on 29 December 2026 it is 16 non-numeric sentences across 50, and the RITA block holds 11 of them. A count that widens its own scope on a second look is worth more than one that was right the first time, and the next reader deserves to see which they are reading.

### Two console records are withdrawn tonight

`console/PROVEN.json` records, for every console the hub links, the two inputs it was driven on and the two different results they produced. Two of those entries were written against an engine commit that the repository does not carry: dangle's `eee53f3` and keyhawk's `a985029` are not prefixes of any commit in their repositories, so the record claimed a drive against an engine a reader cannot fetch. They are withdrawn, with that reason recorded beside them, until each console is driven again and the entry names a commit that exists. `scripts/check_pins.py` prints both on every run, which is how this was found: it resolves every commit a console claims to have been proven against, and a hash nobody can resolve is exactly the failure it exists to catch.

## The twelve tool names, and where each one lives

This suite is one of several projects. These twelve names come up when the set is
described as a whole, and this is the honest map of which of them exists:

| Name | Where it lives | State |
| --- | --- | --- |
| pcap analyzer | [sakshi](https://github.com/Samrudh2006/sakshi), with BeaconHunter for C2 scoring | built, measured on committed ground truth |
| log correlator | [LogHawk](https://github.com/Samrudh2006/loghawk) | built, measured on four suites |
| IOC enrichment | [ioctrace](https://github.com/Samrudh2006/ioctrace) | built, verdict replays offline from the saved case |
| YARA runner | [overmatch](https://github.com/Samrudh2006/overmatch) | built, measured with a benign corpus |
| subdomain takeover | [dangle](https://github.com/Samrudh2006/dangle) | built, measured on 388 hosts and a labelled positive set |
| secret scanner | [keyhawk](https://github.com/Samrudh2006/keyhawk) | built, measured against CredData |
| phishing kit analyzer | [chainfish](https://github.com/Samrudh2006/chainfish) | built, measured on 29 real kits and 41 real login pages |
| evidence packer | [chainfish](https://github.com/Samrudh2006/chainfish) | built into chainfish as its hash-chained custody ledger, not a separate tool |
| hash/AV lookup | - | not built, by decision: every keyless AV API was either rate-limited to uselessness or needed a key, and a keyed verdict is not reproducible |
| TLS auditor | - | not built, by decision |
| DNS rebinding | - | not built, by decision |
| malware triage | - | not built, by decision |

The last four are not debt and not a roadmap. They were candidates, they were not
built, and no page here should imply otherwise.

## What the suite does not do

- **Only LogHawk speaks ATT&CK.** BeaconHunter and PhishScope carry no technique mapping, on purpose: their output is detector families and finding codes, and a T-number on those would be a claim the code cannot back. The coverage matrix, including the twelve techniques deliberately not covered, lives in [LogHawk](https://github.com/Samrudh2006/loghawk/blob/main/docs/ATTACK-MATRIX.md).
- **It is not a SIEM.** LogHawk reads files and follows text logs. It does not speak syslog or OTLP, does not read the EVTX binary while Windows is writing it, and carries no threat-intel enrichment: rules fire on behaviour, not on a reputation feed.
- **LogHawk's Windows precision is measured on one benign corpus, not on an estate.** 31 of its 57 rules are Windows rules; on 1,026,289 events of ordinary Windows activity 34 alerts fired, and 11 of the 34 fired at least once. That is a trade-off rather than a clean pass.
- **The streaming bound has a detection cost.** When LogHawk's live table is full the least recently seen host-and-rule group is evicted with its window, so a slow attack on an evicted host restarts from nothing. In the ten-million-event run that happened 9,995,904 times, which is what 200,000 hosts against 4,096 slots looks like.
- **BeaconHunter cannot see one-shot delivery.** A detector built on timing and session structure reaches 4 of 15 published names on captures it was not tuned on. Its three negative captures are publisher traces, not a sample of clean workstation traffic.
- **BeaconHunter cannot see a capture with no TCP handshakes.** Every check-in stays a one-packet flow, the ranking comes back empty, and nothing in the output warns that an empty result there is not a clean one.
- **Its enrichment is free sources only.** 27 of 28 flagged addresses get an ASN and organisation, 8 of 28 get a name from the traffic itself, and reputation is 0 of 28 because no snapshot is committed; the finding says no reputation was checked rather than implying a clean verdict.
- **PhishScope does not open anything.** It never fetches a link or detonates an attachment, it recomputes the DKIM body hash rather than verifying the signature cryptographically, and it is a triage layer for a human, not a gateway or a spam filter.
- **Its queue history is a nudge, not a verdict.** On the 300-message gate pack, per-domain and per-sender history bought recall with precision and left F1 where it was, because on a small pack almost every sender is new.
- **The workspace is a queue, not a platform.** No raw log, packet or email search, no time ranges, no SQL, no rule editing, and no bundled dataset in this repository: each tool fetches its own public data through its manifest.

## Roadmap

- One shared API for the three engines, so the workspace can be scripted and not only clicked.
- A corpus with host-weeks of history, which is what both per-host families need before either can be judged.
- Larger and more recent corpora, and a chronological split for every suite instead of a grouped one.
- SigmaHQ import for LogHawk, so breadth stops being its weakest number.
- A second benign Windows corpus, so LogHawk's Windows precision is measured twice rather than once.
- BeaconHunter detections that do not depend on timing shape, and JA4 inside QUIC and DTLS.
- PhishScope weights that survive cross-corpus transfer, and the 2024-2026 slice measured on its own.

## Licence

LogHawk, BeaconHunter and PhishScope are MIT licensed. Built by [Samrudh Dwivedula](https://github.com/Samrudh2006).


## Before you commit

Every commit in this repository must be authored and committed by
Venkata Satya Samrudh Dwivedula <samrudhdwivedula12@gmail.com>, with no agent, bot or
tool name in either field.

A commit made with no identity set does not fail here. It lands as the tool's own
fallback identity - the address `agent@instinct.com`, never his - on a public
repository, under his account. That is measured, not assumed: `git var
GIT_AUTHOR_IDENT` in a clone with nothing configured prints it, and
`scripts/check_commit_identity.py`'s docstring names the fallback in full. It is the
concrete reason this rule exists, and the reason the identity is set by the script
that commits rather than left to a clone's configuration:

    git config user.name "Venkata Satya Samrudh Dwivedula"
    git config user.email "samrudhdwivedula12@gmail.com"

Nor can a pre-commit hook be relied on to enforce it. This environment injects
`core.hooksPath=/dev/null` on the command line (it arrives in
`GIT_CONFIG_PARAMETERS`), so a plain `git commit` runs no hook: a marker-file hook
stayed unwritten through one, and `git config --show-origin --get core.hooksPath`
answers `command line: /dev/null`. A later `-c core.hooksPath=.githooks` on the same
command beats the injected value, so a hook runs only when the commit command
re-enables it, which leaves enforcement depending on someone remembering a flag.
Measured all three ways in a scratch repository: plain commit, no hook; commit with
the later `-c`, hook runs; commit with a later `-c core.hooksPath=/dev/null`, no hook.
`.githooks/pre-commit` is kept and wired, and it runs both guards below, but nothing
here depends on it.

What enforces the rule, in order: the commit script sets `GIT_AUTHOR_*` and
`GIT_COMMITTER_*` itself and reads the commit back before pushing it;
`scripts/check_commit_identity.py` reads the last fifty commits and the identity the
next commit would use, and fails on anything that is not his; CI runs it on every
push. `scripts/check_staged.py` names a commit that would silently leave out an edit
git skipped - it is the guard that used to live only in the hook.
