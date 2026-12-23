<p align="center"><img src="docs/charts/header.svg" alt="SOC Analyst Suite: LogHawk, BeaconHunter and PhishScope" width="440"></p>

**Three SOC analyst tools that run on your own file, one workspace that keeps the cases, and an evaluation published for every number.**

[![figures](https://github.com/Samrudh2006/soc-suite/actions/workflows/figures.yml/badge.svg)](https://github.com/Samrudh2006/soc-suite/actions/workflows/figures.yml)
![license: MIT](https://img.shields.io/badge/license-MIT-f0a726.svg)
![python](https://img.shields.io/badge/python-3.9%2B-f0a726.svg)

**Live workspace:** <https://soc-suite.onrender.com/> · **Hub:** <https://samrudh2006.github.io/soc-suite/> · **Measured facts:** <https://samrudh2006.github.io/soc-suite/facts.html> · **For a machine:** [llms.txt](https://samrudh2006.github.io/soc-suite/llms.txt)

LogHawk reads log files, BeaconHunter reads packet captures, PhishScope reads reported email. Each one is a working engine you can point at your own file, and each one publishes what it measured on public data, including the parts that are unflattering.

**LogHawk** · log triage · [console](https://samrudh2006.github.io/loghawk/) · [source](https://github.com/Samrudh2006/loghawk)<br>
Reads sshd, syslog, web, Windows Security/Sysmon and auditd logs, maps findings to ATT&CK, correlates alerts into incidents and writes a ticket.
Measured: precision **1.0000** at recall **0.2521** on 61,065 labelled web requests, HDFS F1 **0.6602**, 12 of 12 evaluable ATT&CK scenarios, and **0 of 12** on techniques with no rule (0 of 15 on the set it replaced).

**BeaconHunter** · network · [console](https://samrudh2006.github.io/beaconhunter/) · [source](https://github.com/Samrudh2006/beaconhunter)<br>
Parses pcap and pcapng itself, scores periodic check-ins, sustained sessions, DNS tunnelling and TLS fingerprints, and ranks the flows that behave like C2.
Measured: **18 of 18** labelled C2 endpoints, precision **0.857**, recall **1.000** on 18 public captures, and **3 of 12** published C2 names on three external captures.

**PhishScope** · mail · [console](https://samrudh2006.github.io/PhishScope/) · [source](https://github.com/Samrudh2006/PhishScope)<br>
Checks SPF, DKIM and DMARC, pulls links and attachments apart, scores the message and writes the analyst verdict.
Measured: precision **0.9606**, recall **0.9438**, F1 **0.9521** on 5,116 held-out messages, and **1.22%** of legitimate mail flagged.

<p align="center"><img src="docs/charts/results.svg" alt="Measured results for each tool on its own corpus and on data from outside it" width="440"></p>

## The workspace

The three consoles each run one engine on one file, in the tab, with nothing uploaded. The workspace keeps the investigation.

**Where its code lives:** on the [`soc-case-service`](https://github.com/Samrudh2006/soc-suite/tree/soc-case-service) branch, not on this one, because this branch publishes the hub you are reading. That branch holds the FastAPI service, the PostgreSQL schema and its row-level security policies, the append-only hash-chained audit log, the revision-checked case writes and the SSRF-guarded fetcher, with its own tests.

- **One queue for all three.** Pick PhishScope, LogHawk or BeaconHunter, upload an `.eml`, a log file or a packet capture, and the same engine runs on the server.
- **Every run becomes a case.** The report, the findings, a status (open, in review, closed), an assignee, and the history of who changed what.
- **A query console over the saved cases.** `field:value`, quoted phrases, `AND`/`OR`/`NOT`, and `| stats count by rule`, `host` or `technique`, so "which rule fires most in this workspace" is one line.
- **A ticket per case.** Download the case as JSON and carry it into whatever the team already uses.
- **Health:** <https://soc-suite.onrender.com/healthz> answers `{"status":"ok"}`.

Accounts are provisioned per workspace, so every case carries who opened it. What the workspace does not do, by design: email uploads are capped at 1 MiB and only the report is saved, not the original file; links in a report are shown as text and never fetched; DNS checks are off; the query console covers a case row plus up to 500 findings, returns at most 100 rows, and has no raw log, packet or email search, no time ranges and no SQL. The instance is a free one, so the first request after a quiet night can take up to a minute.

## Screenshots

Real captures of the running tools, not mockups.

![LogHawk's console after running its OpenSSH sample: 300 events, 4 alerts, and the queue with priority, ATT&CK technique and risk score](card-loghawk.png)

LogHawk's queue on a sample capture. Each incident carries the priority, the ATT&CK techniques behind it and a risk score, and opens into a ticket.

![BeaconHunter with a real DNS-tunnel capture loaded: 18/18 endpoints, 14/14 captures and 0.86 precision in the header, and the iodine tunnel scored 76.7 with its queries](beaconhunter.png)

BeaconHunter replaying a NetSupport RAT capture. The header counts the whole corpus, and the console rounds precision to two places, so 0.857 reads as 0.86 there.

![PhishScope analysing a real phishing message: score 100, MALICIOUS, SPF, DKIM and DMARC all none, with the evidence lines underneath](phishscope.png)

PhishScope's replay queue. Every message is scored, the authentication verdicts sit beside it, and the evidence column shows what moved the score.

## Measured results

Every figure below is a field in a committed result file. "Data" is what was measured, because the three tools do not measure the same thing, and "Read from" is the file the number comes from.

### LogHawk

| Suite | Data | Result | Read from |
| --- | --- | --- | --- |
| CSIC 2010 web requests | 61,065 labelled requests, 25,065 of them attacks | precision **1.0000**, recall **0.2521**, F1 0.4026, 0 false positives on 36,000 normal requests | `eval/results.json` → `suites[0]` |
| LogHub HDFS baseline | 1,561 held-out blocks, 69 of them anomalous | precision 1.0000, recall 0.4928, F1 **0.6602** | `eval/results.json` → `suites[1]` |
| MITRE ATT&CK captures | 13 scenarios, 12 evaluable, 25,921 events | coverage **12 of 12**, 51 alerts, **2.0 alerts per 1,000 events** | `eval/results.json` → `suites[2]` |
| Held-out ATT&CK techniques | 12 techniques frozen 23 Dec 2026, no rule written for any of them | coverage **0 of 12**; the set it replaced stays at **0 of 15** (42 alerts over 103,153 events) | `eval/results.json` → `suites[3]` |
| Windows benign activity | 682 evtx files, 1,026,289 events | **0.03 alerts per 1,000 events**, 34 alerts, 11 of 31 Windows rules fired | `eval/results.json` → `suites[4]` |

Per-rule precision, the HDFS threshold sweep and the ATT&CK table are in `eval/RESULTS.md`.

### BeaconHunter

| Suite | Data | Result | Read from |
| --- | --- | --- | --- |
| Labelled capture corpus | 18 public captures, 1,803,589 packets, 491,025 flows | **18 of 18** endpoints, **14 of 14** malware captures, precision **0.857**, recall **1.000** (18 TP, 3 FP, 0 FN) | `results/eval.json` → `combined` |
| Leave-one-capture-out | 18 folds, the cutoff chosen on the other 17 | beacon 8 TP, 1 FP, 10 FN; session 16 TP, 2 FP, 2 FN; the same cutoffs chosen in all 18 folds | `results/holdout.json` |
| External captures | 3 Malware Traffic Analysis captures, 12 published C2 names | **3 of 12** names found | `data/external.json` |
| Throughput | 668.7 MB, 1,803,589 packets, one CPU | **47.7 MB/s**, 14.02 s total, median capture 0.317 s, peak memory 400.3 MB | `results/bench.json` |

The RITA v5 port on the same corpus is in `comparison/results.json`, written up in `docs/COMPARISON.md`; the per-capture table is in `results/captures/`.

### PhishScope

| Suite | Data | Result | Read from |
| --- | --- | --- | --- |
| Held-out test set | 5,116 real messages: 3,098 phishing, 1,475 ham, 543 spam | precision **0.9606**, recall **0.9438**, F1 **0.9521**, ROC AUC 0.9851, **1.22%** of ham flagged | `eval/results/metrics.json` → `test_pooled` |
| Cross-corpus transfer | Train on one phishing source, test on the other | F1 **0.6128** one way, **0.2456** the other | `eval/results/cross_corpus.json` |
| Live URL feed | 300 OpenPhish URLs and 300 Tranco top-100k URLs, URL half of the engine only | recall **54.3%** (163 of 300), precision 0.982, benign flag rate 1.0% | `eval/results/external_urls.json` |

The per-source table, the ablation against a TF-IDF baseline and the calibration curve are in `eval/results/`.

Three things worth knowing before quoting any of it:

- **LogHawk's 12 of 12 is circular and 0 of 12 is the honest number.** The ATT&CK rules were written while reading those captures, so coverage there shows the rules fire on the data they were built from. Twelve techniques from `splunk/attack_data`, frozen on 23 Dec 2026, are held out with no rule written for them, and not one is detected. The fifteen techniques measured before any rule targeted them stay published beside it at 0 of 15.
- **BeaconHunter's corpus number is tuned on the corpus.** Both cutoffs were chosen by looking at the same 18 captures. The leave-one-capture-out folds and the three external captures are the counterweight, and they say 3 of 12.
- **PhishScope explains rather than wins.** A TF-IDF text baseline reaches F1 0.999 on the rows that exclude the 2024-2026 list mail. PhishScope is a triage tool whose verdict an analyst can check line by line, and its cross-corpus transfer collapses to 0.6128 and 0.2456.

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

CI runs both checks on every push, so a stale number fails the build instead of shipping. Each tool's own CI does the same job inside its repository: LogHawk reproduces its committed results from a fresh run, BeaconHunter re-runs the held-out check and its README check, and PhishScope checks that the console's copy of the engine is byte-identical to the package.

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

1. **One engine per tool, Python standard library only.** LogHawk parses six log formats and scores 48 JSON rules. BeaconHunter reads pcap and pcapng itself and scores flows. PhishScope parses `.eml`, recomputes the body hash, and scores 45 features.
2. **The same code runs three ways.** From a command line, in the browser tab through Pyodide and a JS port, and on the workspace server. The console's copy of the engine is checked byte for byte in PhishScope's CI and rebuilt as one bundle in LogHawk's.
3. **The workspace owns the case.** Upload, run, save the report, assign it, move it through a status, search the saved findings, export the ticket.
4. **The hub publishes the numbers.** `figures.json` feeds the JSON-LD, `facts.html`, `llms.txt` and the chart on this page, and the check in CI keeps all of them equal to the tools' own committed results.

## Quickstart

The hub and its checks:

```bash
python3 scripts/sync_figures.py --check --verify-repos ../repos
python3 scripts/build_readme_assets.py --check
python3 -m pytest tests -q
```

LogHawk, on its own log file:

```bash
git clone https://github.com/Samrudh2006/loghawk && cd loghawk && pip install -e .
python -m loghawk.cli triage --input /var/log/auth.log --format auto --out runs/today
python -m eval.run_eval --data datasets --out eval
```

BeaconHunter, on a capture:

```bash
git clone https://github.com/Samrudh2006/beaconhunter && cd beaconhunter && pip install -e .
python -m beaconhunter fetch-captures
python -m beaconhunter analyze 2026-11-16-Unidentified-ClickFix-pushes-NetSupport-RAT.pcap
```

PhishScope, on an email:

```bash
git clone https://github.com/Samrudh2006/PhishScope && cd PhishScope && pip install -e .
phishscope scan suspicious.eml
phishscope scan suspicious.eml --format json --report ticket.json
```

Each repository's own README carries the full command list: datasets, evaluation, gates, regression suites and the static build for the console.

## Tests and CI

| Repository | What CI runs on every push |
| --- | --- |
| `loghawk` | unit tests and rule regression fixtures, the engine bundle is current, the precision and recall gate on CSIC 2010, and a fresh run that must reproduce the committed results |
| `beaconhunter` | unit tests and a CLI smoke test, every detector still firing on its real capture, the precision gate, the held-out check reproducing the published numbers, and the README numbers matching the committed results |
| `PhishScope` | pytest on Python 3.10, 3.11 and 3.12, and a check that the console's engine files are byte-identical to the package |
| `soc-suite` | figures agree across `index.html`, `facts.html`, `llms.txt` and `README.md` and with each tool's facts page at the pinned commit, the charts match `figures.json`, and the hub's own tests |

## What the suite does not do

- **Only LogHawk speaks ATT&CK.** BeaconHunter and PhishScope carry no technique mapping, on purpose: their output is detector families and finding codes, and a T-number on those would be a claim the code cannot back. The coverage matrix, including the 15 techniques deliberately not covered, lives in [LogHawk](https://github.com/Samrudh2006/loghawk/blob/main/docs/ATTACK-MATRIX.md).
- **It is not a SIEM.** LogHawk reads files. Nothing tails, forwards or queries a live estate, and there is no threat-intel enrichment: rules fire on behaviour, not on a reputation feed.
- **LogHawk's Windows precision is measured on one benign corpus, not on an estate.** 31 of its 52 rules are Windows rules; on 1,026,289 events of ordinary Windows activity 34 alerts fired, which is a trade-off rather than a clean pass.
- **BeaconHunter cannot see one-shot delivery.** A detector built on timing and session structure reaches 3 of 12 published names on captures it was not tuned on. Its three negative captures are publisher traces, not a sample of clean workstation traffic.
- **PhishScope does not open anything.** It never fetches a link or detonates an attachment, it recomputes the DKIM body hash rather than verifying the signature cryptographically, and it is a triage layer for a human, not a gateway or a spam filter.
- **The workspace is a queue, not a platform.** No raw log, packet or email search, no time ranges, no SQL, no rule editing, and no bundled dataset in this repository: each tool fetches its own public data through its manifest.

## Roadmap

- One shared API for the three engines, so the workspace can be scripted and not only clicked.
- Larger and more recent corpora, and a chronological split for every suite instead of a grouped one.
- SigmaHQ import for LogHawk, so breadth stops being its weakest number.
- A second benign Windows corpus, so LogHawk's Windows precision is measured twice rather than once.
- BeaconHunter detections that do not depend on timing shape, for captures that only carry a payload transfer.
- PhishScope weights that survive cross-corpus transfer, and the 2024-2026 slice measured on its own.

## Licence

LogHawk, BeaconHunter and PhishScope are MIT licensed. Built by [Samrudh Dwivedula](https://github.com/Samrudh2006).
