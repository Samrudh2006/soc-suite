# SOC Analyst Suite

The one page that presents three SOC analyst tools together, built by
[Samrudh Dwivedula](https://github.com/Samrudh2006).

| Tool | What it does | Console | Source |
| --- | --- | --- | --- |
| **LogHawk** | Log triage: parses auth, syslog, web, Windows and auditd logs, scores ATT&CK-mapped detections, correlates them into incident tickets | [loghawk](https://samrudh2006.github.io/loghawk/) | [repo](https://github.com/Samrudh2006/loghawk) |
| **BeaconHunter** | C2 detection in packet captures: periodic beacons, sustained sessions, DNS tunnelling, JA3 | [beaconhunter](https://samrudh2006.github.io/beaconhunter/) | [repo](https://github.com/Samrudh2006/beaconhunter) |
| **PhishScope** | Phishing triage: SPF/DKIM/DMARC checks, IOC extraction, risk scoring and analyst verdicts | [phishscope](https://samrudh2006.github.io/PhishScope/) | [repo](https://github.com/Samrudh2006/PhishScope) |

## The page

A single static `index.html` with no build step, no framework and no external requests.

Each console stands on its own. This page exists because the three belong to the same workflow, and
because a single link is easier to hand over than three.

The screenshots are real captures: LogHawk's is a crop of its published dashboard, BeaconHunter's is
its published dashboard, PhishScope's is its live console.

## Numbers

Every figure on the page comes from the tool's own repository, from its README or its published
evaluation output. Where a measurement is missing, the page says so instead of estimating it. The
full results live here:

- LogHawk: `eval/RESULTS.md`
- BeaconHunter: `results/eval.json`
- PhishScope: `eval/results/metrics.json` and `eval/results/cross_corpus.json`
