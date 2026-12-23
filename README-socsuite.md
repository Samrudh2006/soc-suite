# socsuite

One command for three tools, one install.

```bash
pip install socsuite
socsuite hawk  auth.log          # log triage      -> loghawk triage
socsuite hunt  capture.pcap      # network         -> beaconhunter analyze
socsuite phish reported.eml      # reported mail   -> phishscope scan
socsuite doctor                  # which engines are installed
```

Each verb is a pass-through, not a wrapper. Everything after it goes to that
engine's own command line unchanged, so the engine's real subcommands and real
help work:

```bash
socsuite hawk explain incident.log
socsuite phish scan-dir mailbox/ --format json
socsuite hunt aggregate --results sensor-a.json sensor-b.json
socsuite hunt analyze --help        # the engine's help, not a copy of it
```

When the first argument is not one of the engine's subcommands, the engine's
default action is supplied: `hawk` triages, `hunt` analyses, `phish` scans. That
is why `socsuite hawk auth.log` does the useful thing without a verb.

## Why this exists and why it is this thin

The three engines ship on their own schedules and their own versions. A change to
PhishScope's URL engine should not force a BeaconHunter release, so they stay
separate packages and this one only knows which verb runs which engine. There is
no shared code between the engines here, no re-exported API, and no second copy of
anything: a wrapper that reimplemented behaviour would drift from the engines
within a release, and the drift would be invisible until someone compared outputs.

The dispatch reads each engine's own subcommand list off its parser at call time
rather than hard-coding one, so a subcommand added to an engine works through
`socsuite` the day it ships.

## What it does not do

- It does not bundle the engines' data, corpora or models. Each engine ships its
  own and pins it.
- It does not unify their output formats. `hawk` writes a run, `hunt` writes
  findings, `phish` writes a verdict, and each is the shape that tool's own docs
  describe. If you need one format across all three, that is a real feature and it
  is not this package.
- It does not run without the engines installed. `socsuite doctor` says which one
  is missing and the exact `pip install` for it.

MIT.
