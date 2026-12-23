"""Keep the hub's figures in one place.

`figures.json` is the only place a number is written down. The JSON-LD block in
`index.html` is generated from it, and `facts.html`, `llms.txt` and `README.md`
are checked against it, so the page a person reads, the page a machine reads and
the page a recruiter opens on GitHub cannot drift apart.

    python3 scripts/sync_figures.py --write           # regenerate the JSON-LD
    python3 scripts/sync_figures.py --check           # fail on any disagreement
    python3 scripts/sync_figures.py --check --verify-repos DIR

`--verify-repos DIR` also checks each tool's own generated facts page at the
pinned commit, from a checkout under DIR (DIR/loghawk, DIR/beaconhunter,
DIR/PhishScope). That is the check CI runs; without it the other surfaces are
only checked against figures.json.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
FIGURES = os.path.join(ROOT, "figures.json")
INDEX = os.path.join(ROOT, "index.html")
FACTS = os.path.join(ROOT, "facts.html")
LLMS = os.path.join(ROOT, "llms.txt")
README = os.path.join(ROOT, "README.md")

BLOCK = re.compile(r'(<script[^>]*application/ld\+json[^>]*>)(.*?)(</script>)', re.S)
NAMES = {"loghawk": "LogHawk", "beaconhunter": "BeaconHunter", "phishscope": "PhishScope"}


def load():
    with open(FIGURES, encoding="utf-8") as fh:
        return json.load(fh)["tools"]


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def jsonld_props(html):
    """Map tool name -> list of (property name, value) from the JSON-LD graph."""
    match = BLOCK.search(html)
    if not match:
        raise SystemExit("index.html has no application/ld+json block")
    data = json.loads(match.group(2))
    out = {}
    for node in data.get("@graph", []):
        name = node.get("name")
        props = node.get("additionalProperty") or []
        if name and props:
            out[name] = [(p["name"], p["value"]) for p in props]
    return out


def write(html, tools):
    """Rewrite every JSON-LD property value from figures.json, leaving layout alone."""
    match = BLOCK.search(html)
    body = match.group(2)
    changed = 0
    for tool in tools.values():
        for prop in tool["jsonld"]:
            pattern = re.compile(
                r'("name":\s*%s,\s*\n\s*"value":\s*")([^"]*)(")'
                % re.escape(json.dumps(prop["name"])))
            body, n = pattern.subn(lambda m: m.group(1) + prop["value"] + m.group(3), body)
            if n != 1:
                raise SystemExit(
                    f'JSON-LD property {prop["name"]!r} matched {n} times, expected 1')
            changed += n
    return html[:match.start(2)] + body + html[match.end(2):], changed


def check_local(tools, problems):
    index = read(INDEX)
    facts = read(FACTS)
    llms = read(LLMS)
    readme = read(README)
    props = jsonld_props(index)
    for tool, spec in tools.items():
        name = NAMES[tool]
        want = [(p["name"], p["value"]) for p in spec["jsonld"]]
        got = props.get(name)
        if got is None:
            problems.append(f"index.html JSON-LD has no figures for {name}")
        else:
            if [n for n, _ in got] != [n for n, _ in want]:
                problems.append(f"{name} JSON-LD property names changed: {got}")
            else:
                for (n1, v1), (_, v2) in zip(got, want):
                    if v1 != v2:
                        problems.append(
                            f"{name} JSON-LD {n1!r}: index says {v1!r}, figures.json says {v2!r}")
        for path, text in (("facts.html", facts), ("llms.txt", llms), ("README.md", readme)):
            for phrase in spec["phrases"].get(path, []):
                if phrase not in text:
                    problems.append(f"{path} does not contain {phrase!r} ({name})")


def check_repos(tools, repos_dir, problems):
    for tool, spec in tools.items():
        src = spec["source"]
        local = os.path.join(repos_dir, src["repo"].split("/")[1])
        if not os.path.isdir(local):
            problems.append(f"{src['repo']} is not checked out at {local}")
            continue
        try:
            page = subprocess.run(
                ["git", "-C", local, "show", f"{src['commit']}:{src['path']}"],
                capture_output=True, text=True, check=True).stdout
        except subprocess.CalledProcessError as exc:
            problems.append(
                f"{src['repo']}: cannot read {src['path']} at {src['commit']}: {exc.stderr.strip()}")
            continue
        for value in spec["probe"]:
            if value not in page:
                problems.append(
                    f"{src['repo']} facts page at {src['commit']} does not show {value!r} ({tool})")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--verify-repos")
    args = parser.parse_args()
    if not (args.write or args.check):
        parser.error("pass --write or --check")

    tools = load()
    if args.write:
        html, changed = write(read(INDEX), tools)
        with open(INDEX, "w", encoding="utf-8") as fh:
            fh.write(html)
        print(f"wrote {changed} JSON-LD values in index.html from figures.json")

    if args.check:
        problems = []
        check_local(tools, problems)
        if args.verify_repos:
            check_repos(tools, args.verify_repos, problems)
        if problems:
            print("figure drift:")
            for p in problems:
                print("  -", p)
            return 1
        print("figures agree across index.html, facts.html, llms.txt, README.md"
              + (" and the tool repositories" if args.verify_repos else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
