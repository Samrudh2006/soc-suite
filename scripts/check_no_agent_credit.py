#!/usr/bin/env python3
"""No page in this hub tells a reader an agent produced, holds or verified anything.

The rule is his: his projects carry his name and no agent names. A commit authored by an
agent breaks it, and so does a sentence on a public page that says an agent is holding a
key, signing a seal or writing the output. dastavej's page rendered "witness record
verified (agent-held second key (dastavej task agent))", which is the failure this looks
for.

The word "agent" itself is not the problem and is not matched. kapala and pramana are
tools that watch AI agents, and a page that says so is describing its subject. What is
matched is credit: a phrase that makes an agent the actor behind the artefact.

    python3 scripts/check_no_agent_credit.py            # every user-facing surface
    python3 scripts/check_no_agent_credit.py --json
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# What a reader sees: the pages, the machine summary, and the readme a visitor lands on.
SURFACES = [
    "index.html",
    "facts.html",
    "docs.html",
    "coverage.html",
    "console.html",
    "llms.txt",
    "README.md",
]

# Phrases that give an agent the credit, plus model and tool names that only appear when
# something is being attributed. Word boundaries keep "agents" in a tool description and
# "laptop" out of it.
CREDIT = [
    r"\btask agent\b",
    r"\binstinct agent\b",
    r"\bagent-held\b",
    r"\bheld by (the|an) agent\b",
    r"\b(produced|generated|written|built|authored|verified|signed) by (the|an) agent\b",
    r"\bautomated by\b",
    r"\bas an ai\b",
    r"\bclaude\b",
    r"\bcopilot\b",
    r"\bopenai\b",
    r"\banthropic\b",
    r"\bchatgpt\b",
    r"\bgpt-[0-9]",
]
PATTERN = re.compile("|".join(CREDIT), re.I)


def scan(path: str) -> list:
    """Every credit phrase in one file, with the sentence around it."""
    try:
        text = open(path, encoding="utf-8").read()
    except OSError:
        return []
    found = []
    for match in PATTERN.finditer(text):
        line = text.count("\n", 0, match.start()) + 1
        context = re.sub(r"\s+", " ", text[max(0, match.start() - 70):match.start() + 70]).strip()
        found.append({"file": os.path.relpath(path, ROOT), "line": line,
                      "phrase": match.group(0), "context": context})
    return found


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    found = []
    for surface in SURFACES:
        found += scan(os.path.join(ROOT, surface))

    if args.json:
        print(json.dumps({"hits": len(found), "found": found}, indent=1))
    else:
        for hit in found:
            print("FAIL %(file)s:%(line)s credits an agent with %(phrase)r: %(context)s" % hit)
        print("%d of %d surfaces read; %d credit phrase(s)"
              % (sum(1 for s in SURFACES if os.path.exists(os.path.join(ROOT, s))),
                 len(SURFACES), len(found)))
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
