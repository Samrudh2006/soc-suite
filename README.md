# SOC Analyst Suite

The one page that presents three SOC analyst tools together, built by
[Samrudh Dwivedula](https://github.com/Samrudh2006).

| Tool | What it does | Console | Source |
| --- | --- | --- | --- |
| **LogHawk** | Log triage: parses auth, syslog, web, Windows and auditd logs, scores ATT&CK-mapped detections, correlates them into incident tickets | [loghawk](https://samrudh2006.github.io/loghawk/) | [repo](https://github.com/Samrudh2006/loghawk) |
| **BeaconHunter** | C2 detection in packet captures: periodic beacons, sustained sessions, DNS tunnelling, JA3 | [beaconhunter](https://samrudh2006.github.io/beaconhunter/) | [repo](https://github.com/Samrudh2006/beaconhunter) |
| **PhishScope** | Phishing triage for reported mail | in development | — |

## The page

A single static `index.html` with no build step, no framework and no external requests. The two
screenshots are crops of the tools' own published dashboards.

Each console stands on its own. This page exists because the three belong to the same workflow, and
because a single link is easier to hand over than three.

## Numbers

Every figure on the page is quoted from the tool's own README and produced by that tool's own
evaluation harness on public data. Where a measurement is missing, the page says so instead of
estimating it. The full tables live in each repository:

- LogHawk: `eval/RESULTS.md`
- BeaconHunter: `results/eval.json`
