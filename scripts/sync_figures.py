"""Keep the hub's figures in one place.

`figures.json` is the only place a number is written down. The JSON-LD block in
`index.html` is generated from it, and `facts.html`, `llms.txt` and `README.md`
are checked against it, so the page a person reads, the page a machine reads and
the page a recruiter opens on GitHub cannot drift apart.

    python3 scripts/sync_figures.py --write           # regenerate the JSON-LD
    python3 scripts/sync_figures.py --check           # fail on any disagreement
    python3 scripts/sync_figures.py --check --verify-repos DIR
    python3 scripts/sync_figures.py --check --verify-live

`--verify-repos DIR` also checks each tool's own generated facts page at the
pinned commit, from a checkout under DIR (DIR/loghawk, DIR/beaconhunter,
DIR/PhishScope). That is the check CI runs; without it the other surfaces are
only checked against figures.json.

`--verify-live` fetches the pages as a reader gets them - the hub, the hub facts
page and each tool's facts page on github.io - and fails when a published number
disagrees with figures.json. Checking the source tree cannot see a deploy that
never ran or a cached page still serving last week's figures; this can.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys

try:                                     # run as a script, or imported as a module
    import atomic_io
except ImportError:                      # imported from the repository root
    import sys as _sys, os as _os
    _sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
    import atomic_io

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
FIGURES = os.path.join(ROOT, "figures.json")
INDEX = os.path.join(ROOT, "index.html")
FACTS = os.path.join(ROOT, "facts.html")
LLMS = os.path.join(ROOT, "llms.txt")
README = os.path.join(ROOT, "README.md")

BLOCK = re.compile(r'(<script[^>]*application/ld\+json[^>]*>)(.*?)(</script>)', re.S)
NAMES = {
    "loghawk": "LogHawk",
    "beaconhunter": "BeaconHunter",
    "phishscope": "PhishScope",
    "sakshi": "Sakshi",
    "ioctrace": "IOCTrace",
    "anveshana": "Anveshana",
    "chainfish": "Chainfish",
    "overmatch": "Overmatch",
    "keyhawk": "Keyhawk",
    "vajra": "Vajra",
    "shruti": "Shruti",
    "dangle": "Dangle",
    "kapala": "Kapala",
    "dastavej": "Dastavej",
    "pramana": "Pramana",
    "kavacham": "Kavacham",
}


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
    withheld_names = {(tool, figure["name"])
                      for tool, spec in tools.items()
                      for figure in (spec.get("withheld") or [])}
    if withheld_names:
        # Removing the visible row is not enough: the JSON-LD block is what a
        # crawler reads, and a figure withheld from readers must not survive there.
        data = json.loads(body)
        for node in data.get("@graph", []):
            props = node.get("additionalProperty") or []
            kept = [p for p in props
                    if not any(name == p.get("name") for _t, name in withheld_names)]
            if len(kept) != len(props):
                node["additionalProperty"] = kept
        body = json.dumps(data, ensure_ascii=False, separators=(", ", ": "))
    # A figure that leaves figures.json must leave the page with it. Renaming one -
    # beaconhunter's "External captures, published C2 names found" became "published names
    # found" at edc08da - used to leave the old property in the block, so the page carried
    # both names for one number and the check could only report the names as changed. The
    # generator is the authority for this block: anything it does not declare is pruned.
    declared = {NAMES.get(key, key): {prop["name"] for prop in tool["jsonld"]}
                for key, tool in tools.items()}
    if declared:
        data = json.loads(body)
        pruned = 0
        for node in data.get("@graph", []):
            names = declared.get(node.get("name"))
            if names is None:
                continue
            props = node.get("additionalProperty") or []
            kept = [p for p in props if p.get("name") in names]
            if len(kept) != len(props):
                pruned += len(props) - len(kept)
                node["additionalProperty"] = kept
        if pruned:
            body = json.dumps(data, ensure_ascii=False, separators=(", ", ": "))
    # A figure the page has never carried has no property to rewrite, so it is added to
    # its tool's node first and the substitution below then finds it. Until this, a new
    # row could only be published by hand-editing the block, which is the one thing the
    # generator exists to prevent.
    missing_props = {}
    for key, tool in tools.items():
        node_name = NAMES.get(key, key)
        for prop in tool["jsonld"]:
            if ('"name": %s' % json.dumps(prop["name"])) not in body:
                missing_props.setdefault(node_name, []).append(prop)
    if missing_props:
        data = json.loads(body)
        for node in data.get("@graph", []):
            for prop in missing_props.get(node.get("name"), []):
                node.setdefault("additionalProperty", []).append(
                    {"@type": "PropertyValue", "name": prop["name"], "value": prop["value"]})
        body = json.dumps(data, ensure_ascii=False, separators=(", ", ": "))
    for tool in tools.values():
        for prop in tool["jsonld"]:
            pattern = re.compile(
                r'("name":\s*%s,\s*"value":\s*")([^"]*)(")'
                % re.escape(json.dumps(prop["name"])))
            body, n = pattern.subn(lambda m: m.group(1) + prop["value"] + m.group(3), body)
            if n != 1:
                raise SystemExit(
                    f'JSON-LD property {prop["name"]!r} matched {n} times, expected 1')
            changed += n
    out = html[:match.start(2)] + body + html[match.end(2):]
    # The hub table prints the same figure beside its label as
    # <span class="f"><b>value</b> label</span>, outside the JSON-LD block. Rewriting
    # only the JSON-LD left the visible number stale, and check_page.py then found a
    # figure on the page that figures.json no longer produced.
    for key, tool in tools.items():
        for prop in tool["jsonld"]:
            # A row's label may carry a tail after the figure's name ("Independently
            # reproduced peak resident set, re-run on a different machine"), so the
            # name is anchored right after the bold value rather than required to be
            # the whole label. Requiring the whole label left that row unrewritten
            # while the JSON-LD moved, and check_page caught the two disagreeing.
            table = re.compile(
                r'(<span class="f"><b>)([^<]*)(</b>\s*%s[^<]*</span>)' % re.escape(prop["name"]))
            out, t = table.subn(lambda m: m.group(1) + prop["value"] + m.group(3), out)
            changed += t
            if t:
                continue
            # A figure the row has never carried is appended before the pin, so the
            # page shows it and check_page finds it, rather than the generator writing
            # the JSON-LD and leaving the visible row a figure short.
            span = ('<span class="f"><b>%s</b> %s</span>'
                    % (prop["value"].replace("&", "&amp;").replace("<", "&lt;"),
                       prop["name"]))
            # Case-insensitive: the row's name cell is not always the display name's case
            # (the hub writes "dangle" and "kapala" lowercase), so an exact match found no row
            # and the generator refused to add a figure the page was meant to carry
            # (2026-12-30, adding dangle's matched/unprobeable pair).
            row = re.compile(r'(<td class="nm"><b>%s</b>.*?)(<span class="pin">)'
                             % re.escape(NAMES.get(key, key)), re.S | re.I)
            out, n = row.subn(lambda m: m.group(1) + span + m.group(2), out, count=1)
            if n != 1:
                raise SystemExit("no row for %r to add %r to" % (key, prop["name"]))
            changed += n
    # A rename leaves the visible row behind for the same reason: the label is how the
    # span is found, so a property that changed name matches nothing and its old span
    # stays beside the new one. Anything in a tool's figure cell that does not begin with
    # a declared figure name is removed; the generator is the authority for that cell.
    for key, tool in tools.items():
        node = NAMES.get(key, key)
        names = [prop["name"] for prop in tool["jsonld"]]
        cell = re.compile(r'(<td class="nm"><b>%s</b>.*?<td class="lk">)' % re.escape(node), re.S)
        found = cell.search(out)
        if not found:
            continue
        original = found.group(1)
        # A row may carry a note inside the span (<i class="nt">...</i>), and the first version
        # of this prune required the span to end right after the label - so a figure withdrawn
        # from figures.json stayed on the page whenever it had a note, which is most of them.
        # Measured 2027-01-02 withdrawing loghawk's "Streaming events per second": the row
        # survived its own removal and check_page refused the number the hub no longer produced.
        kept = re.sub(
            r'<span class="f"><b>[^<]*</b>([^<]*)(?:<i class="nt">.*?</i>)?</span>',
            lambda m: m.group(0) if any(m.group(1).strip().startswith(n) for n in names) else "",
            original)
        if kept != original:
            out = out[:found.start(1)] + kept + out[found.end(1):]
    # A withheld figure is not published at all. Dropping it from the JSON-LD is not
    # enough: the visible row would stay on the page carrying the number nobody can
    # vouch for, which is the exact thing being withheld. The row goes with it.
    for tool, spec in tools.items():
        for figure in spec.get("withheld") or []:
            row = re.compile(r'<span class="f"><b>[^<]*</b>\s*%s\s*(?:<i class="nt">.*?</i>)?</span>'
                             % re.escape(figure["name"]))
            # Zero is fine: the row is gone, which is what a second run should find.
            out, n = row.subn("", out)
            if n > 1:
                raise SystemExit("withheld figure %r matched %d rows on the page, expected 0 or 1"
                                 % (figure["name"], n))
            changed += n
    # The pin printed beside each tool's figures is generated for the same reason
    # the figures are: a hand-kept pin on the page drifted from figures.json three
    # times today, and check_page.py caught it only because it compares the two.
    # Everything after "pinned <sha>" is kept - some rows say where else the tool
    # holds, or how the figure was reproduced.
    for tool, spec in tools.items():
        commit = (spec.get("source") or {}).get("commit")
        if not commit:
            continue
        # The table writes some names capitalised and some as the tool key, so both
        # spellings are tried before this gives up.
        for name in dict.fromkeys((NAMES.get(tool, tool), tool)):
            row = re.compile(r'(<td class="nm"><b>%s</b>.*?<span class="pin">pinned )'
                             r'([0-9a-f]{7,40})' % re.escape(name), re.S)
            out, n = row.subn(lambda m: m.group(1) + commit, out, count=1)
            if n == 1:
                changed += n
                break
        else:
            raise SystemExit("the hub table has no pin for %s, so it cannot be kept in step" % tool)
    return out, changed


ROWS = os.path.join(ROOT, "docs", "hub-rows.json")


def write_rows(tools) -> int:
    """Write the hub's row list - label and value exactly as the page renders them.

    Every lane that needs to map its own figures to this hub's rows used to have to ask for
    them. Generated here, in the same script that renders the page, from the same figures.json,
    so the list cannot describe a page that does not exist (2026-12-30).
    """
    doc = {"_comment": "Generated by scripts/sync_figures.py from figures.json - do not edit by "
                       "hand. One entry per row the hub prints: the label and value as rendered, "
                       "and the note or the stated gap beside them.",
           "tools": {}}
    for key, spec in tools.items():
        rows = []
        for prop in spec.get("jsonld") or []:
            row = {"label": prop["name"], "value": prop["value"]}
            if prop.get("note"):
                row["note"] = prop["note"]
            if prop.get("gap"):
                row["gap"] = prop["gap"]
            if prop.get("qualifier"):
                row["qualifier"] = prop["qualifier"]
            if prop.get("divergence"):
                row["divergence"] = prop["divergence"]
            rows.append(row)
        doc["tools"][NAMES.get(key, key)] = rows
    atomic_io.write_text(ROWS, json.dumps(doc, indent=1, ensure_ascii=False) + "\n")
    return sum(len(rows) for rows in doc["tools"].values())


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
        try:
            rows_doc = json.load(open(ROWS, encoding="utf-8"))
        except (OSError, ValueError):
            problems.append("docs/hub-rows.json is missing or does not parse: run "
                            "scripts/sync_figures.py --write")
            rows_doc = {"tools": {}}
        listed = rows_doc.get("tools", {}).get(name) or []
        declared = [{"label": p["name"], "value": p["value"]} for p in spec["jsonld"]]
        if [{"label": r["label"], "value": r["value"]} for r in listed] != declared:
            problems.append(f"docs/hub-rows.json does not list {name}'s rows as the page "
                            f"renders them: regenerate it")
        for path, text in (("facts.html", facts), ("llms.txt", llms), ("README.md", readme)):
            for phrase in spec["phrases"].get(path, []):
                if phrase not in text:
                    problems.append(f"{path} does not contain {phrase!r} ({name})")


def check_repos(tools, repos_dir, problems):
    for tool, spec in tools.items():
        src = spec["source"]
        local = os.path.join(repos_dir, src["repo"].split("/")[1])
        if not os.path.isdir(local):
            # A repository that was not cloned is outside this check, not drift.
            # The workflow clones every pinned repository, so a missing one means
            # someone ran the check by hand with a partial checkout.
            continue
        try:
            page = subprocess.run(
                ["git", "-C", local, "show", f"{src['commit']}:{src['path']}"],
                capture_output=True, text=True, check=True).stdout
        except subprocess.CalledProcessError as exc:
            exists = subprocess.run(
                ["git", "-C", local, "cat-file", "-e", f"{src['commit']}^{{commit}}"],
                capture_output=True, text=True).returncode == 0
            if not exists:
                problems.append(
                    f"{src['repo']}: the pinned commit {src['commit']} is not reachable from any "
                    f"ref, so a clone cannot read {src['path']} there. Pin a commit main still "
                    f"reaches, or a content digest, and re-run.")
            else:
                problems.append(
                    f"{src['repo']}: cannot read {src['path']} at {src['commit']}: {exc.stderr.strip()}")
            continue
        for value in spec.get("probe") or []:
            if value not in page:
                problems.append(
                    f"{src['repo']} facts page at {src['commit']} does not show {value!r} ({tool})")


LIVE_BASE = "https://samrudh2006.github.io"
LIVE_HUB = ("/soc-suite/", "/soc-suite/facts.html")


def live_url(repo: str, path: str) -> str:
    """The URL a facts page is served from: docs/ is the Pages root, not a path."""
    name = repo.split("/")[1]
    if path.startswith("docs/"):
        path = path[len("docs/"):]
    return f"{LIVE_BASE}/{name}/{path}"


def fetch(url: str, cache_buster: str) -> str:
    import urllib.error
    import urllib.request

    request = urllib.request.Request(
        url + ("&" if "?" in url else "?") + "v=" + cache_buster,
        headers={"User-Agent": "soc-suite-figures-check"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.read().decode("utf-8", "replace")
    except urllib.error.URLError as exc:
        raise SystemExit(f"cannot fetch {url}: {exc}")


def check_live(tools, problems, notes=None, drift=None):
    """Two questions that were one, and the difference is what a hold covers.

    The live job used to ask a single question - does the tool's published page state the
    figure the hub publishes - and fail when it did not. For a held pin those two are
    *supposed* to disagree: the hold exists so the hub keeps serving the pinned number rather
    than a number the tool no longer produces. So the check fired correctly on the hold
    working, which is the kind of red that teaches people to ignore red (2026-12-30, loghawk).

    Split:
      1. Does the deployed hub carry the figures.json values? A comparison between the hub and
         its own record, no tool page involved, and it never gets an exemption. This is the
         fault the soc-suite README rows had - a hub stating a number its own source does not.
      2. Does the tool's live page still state the pinned figure? That is drift, and a hold is
         the mechanism for it: reported as a line naming the hold and what releases it.

         It is reported, never gated. A tool repository committing its own re-measurement must
         not turn soc-suite's publish gate red: this hub does not own that repository's commits,
         and a gate that fires on them is a gate that punishes the wrong lane - the same fault
         check_figures_against_head.py was written to remove from the record half, still here in
         the live half on 2027-01-02, when beaconhunter's re-measured facts page froze the hub.
         What keeps a stale pin from going unnoticed is that the line is printed on every run,
         written into the run summary and raised as an annotation, and it reaches the night lane's
         report. Drift is not silence.
    """
    import time
    try:
        from build_console import PIN_HOLD
    except ImportError:                      # imported as a module rather than run as a script
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        from build_console import PIN_HOLD

    notes = [] if notes is None else notes
    drift = [] if drift is None else drift
    stamp = str(int(time.time()))
    for tool, spec in tools.items():
        name = NAMES[tool]
        # Only a tool whose pinned source is a published facts page has a page to
        # fetch. The others pin a data file (bench/results.json, runs/...), which
        # Pages never serves; --verify-repos already reads those out of git, so
        # fetching them here would only produce a 404 and hide the real checks.
        probes = spec.get("probe") or []
        # A probe on a data file is checked from git by --verify-repos; Pages does not
        # serve results/figures.json or bench/results.json, so fetching it here asks for
        # a page that was never published and turns a 404 into a failed deploy gate.
        # chainfish's row was the first to carry a probe against a data file, and this
        # step failed on its 404 on the next run.
        if not probes or not spec["source"]["path"].lower().endswith((".html", ".md")):
            continue
        page = fetch(live_url(spec["source"]["repo"], spec["source"]["path"]), stamp)
        for value in probes:
            if value in page:
                continue
            hold = PIN_HOLD.get(tool)
            if hold:
                notes.append(
                    "%s: pinned %r, and the live facts page no longer states it - held since %s "
                    "(%s); releases when %s"
                    % (name, value, hold.get("held_since", "?"), hold.get("reason", "no reason"),
                       hold.get("unblocked_by", "no release condition")))
            else:
                pinned = (spec.get("source") or {}).get("commit") or ""
                drift.append(
                    "%s: its own page no longer states %r; the hub pins %s and publishes the "
                    "number recorded from that commit, so this is drift to re-pin and re-author "
                    "from the record when the measurement is meant to move, not a fault in the hub"
                    % (name, value, (pinned[:8] or "no commit")))
    hub_facts = fetch(LIVE_BASE + LIVE_HUB[1], stamp)
    for tool, spec in tools.items():
        for phrase in spec["phrases"].get("facts.html", []):
            if phrase not in hub_facts:
                problems.append(
                    f"the published hub facts page does not show {phrase!r} ({tool})")
    hub_index = fetch(LIVE_BASE + LIVE_HUB[0], stamp)
    for tool, spec in tools.items():
        for prop in spec["jsonld"]:
            if prop["value"] not in hub_index:
                problems.append(
                    f"the published hub page does not carry {NAMES[tool]} "
                    f"{prop['name']!r} = {prop['value']!r}")


def figure_sources(tool: str, spec: dict, prop: dict) -> list[dict]:
    """The files that are supposed to state one published figure.

    A figure may legitimately live in more than one place - a rate in the run's
    results file and again in a document that quotes it - so this is a list, and
    a figure passes when any one of them states it. The default is the tool's own
    source, which is what every figure used before this existed.
    """
    sources = prop.get("sources")
    if not sources:
        # No fallback. A figure that inherits its source is the case where nobody chose
        # the file that states it, which is how three of loghawk's numbers came to be
        # published by the hub and vouched by nobody.
        return []
    return [dict(s, repo=s.get("repo") or spec["source"]["repo"],
                 commit=s.get("commit") or spec["source"]["commit"]) for s in sources]


def states(text: str, value: str) -> bool:
    """Whether a file states this value, number by number and on its own boundaries.

    The boundaries are the point. A plain substring test says 82.5 states 82 and that
    82 states 82.5 - both wrong, and the first one is how a rounded figure beside a
    precise one would pass as agreement. Each number is matched as a whole token, with
    and without its thousands separators, so 148,297 states 148297 and 82.5 states
    neither 82 nor 825.
    """
    # A bare number is never taken on a substring: "82" sits inside "82.5" and
    # "148,297" sits inside "148,2971", and both of those are the failure this is for.
    if not re.fullmatch(r"[\d,.]+", value) and value in text:
        return True
    numbers = re.findall(r"\d[\d,.]*", value)
    if not numbers:
        return False
    for number in numbers:
        number = number.rstrip(".")
        plain = number.replace(",", "")
        forms = {number, plain}
        # 148297 and 148,297 are the same number, and a file may write either: the
        # comma form is generated from the digits rather than assumed.
        if plain.isdigit() and len(plain) > 3:
            groups = []
            while plain:
                groups.insert(0, plain[-3:])
                plain = plain[:-3]
            forms.add(",".join(groups))
        pattern = "|".join(r"(?<![\d.,])" + re.escape(f) + r"(?![\d]|\.\d)" for f in forms)
        if not re.search(pattern, text):
            return False
    return True


def shape_of(value: str):
    """A pattern for "the same figure said another way", or None when it cannot be one.

    A figure stated as a phrase - "15 of 15 evaluable", "0.9883 of the 2,477 attacks
    that carry a payload" - can be looked for in a file by its own shape: the numbers
    become wildcards and the words stay. That is what catches a page that states one
    figure twice with two different numbers, which is how loghawk's ATT&CK coverage
    read 15 of 15 in its structured block and 17 of 17 in its own table.

    A bare number gets no shape: "13 of 23" would match every other "N of N" in the
    file, and a check that cries wolf is worse than one that only looks where it can.
    """
    words = re.findall(r"[A-Za-z][A-Za-z'-]+", value)
    # "13 of 23" has one word and it is "of": a shape built from that would match every
    # other N of N in the file. A figure needs real words around its numbers to have a
    # shape worth searching for.
    if not words or (len(words) == 1 and len(words[0]) < 4):
        return None
    parts, index = [], 0
    for match in re.finditer(r"\d[\d,.]*", value):
        parts.append(re.escape(value[index:match.start()]))
        parts.append(r"\d[\d,.]*")
        index = match.end()
    parts.append(re.escape(value[index:]))
    return re.compile("".join(parts), re.I)


def anchored(text: str, anchor: str, value: str) -> list[str]:
    """Every number of this figure's shape on a line carrying the figure's anchor.

    A bare number has no shape of its own - "1.7" is everywhere - so a figure may
    name the label it sits beside instead. The anchor has to be specific enough to
    select the right line: "alerts per 1,000 events" appears twice in loghawk's
    measurement table, once for ATT&CK and once for the Windows corpus, so the
    figure anchors on "ATT&CK captures" and the Windows row is never consulted.
    """
    # Same shape means the same number of decimal places: 1.7 and 1.0000 sit on two
    # different rows of the same table under the same corpus, and only one of them is
    # the alerts-per-1,000 figure.
    decimals = len(value.split(".")[1]) if "." in value else 0
    pattern = (re.compile(r"\d+\.\d{%d}(?!\d)" % decimals) if decimals
               else re.compile(r"\d[\d,]*"))
    found = []
    for line in text.splitlines():
        if anchor.lower() in line.lower():
            found.extend(match.group(0) for match in pattern.finditer(line))
    return found


def statements(text: str, name: str, value: str, structured_only: bool = False) -> list[str]:
    """Every way this file states this figure, so they can be compared with each other.

    `structured_only` keeps the JSON-LD properties and drops the prose. That distinction is the
    difference between a contradiction and a false one: a page that explains a measurement often
    discusses two quantities in the same sentence ("25 folds; the threshold is chosen on the other
    24 captures"), and a check that treats every number near a label as a claim about it reports a
    page contradicting itself when it is doing its job. Measured 2027-01-02 on beaconhunter's
    facts page, whose JSON-LD says 25 captures and whose prose legitimately says 24.
    """
    found = []
    for block in re.findall(r"<script[^>]*application/ld\+json[^>]*>(.*?)</script>", text, re.S):
        try:
            data = json.loads(block)
        except ValueError:
            continue
        stack = [data]
        while stack:
            node = stack.pop()
            if isinstance(node, dict):
                if node.get("name") == name and "value" in node:
                    found.append(str(node["value"]))
                stack.extend(node.values())
            elif isinstance(node, list):
                stack.extend(node)
    if structured_only:
        return found
    pattern = shape_of(value)
    if pattern:
        for match in pattern.finditer(text):
            found.append(match.group(0))
    return found


def check_states(tools: dict, repos: str) -> list[str]:
    """Fail when no named source states a published figure, or a named one does not."""
    problems = []
    for tool, spec in tools.items():
        unvouched = []
        for prop in spec.get("jsonld") or []:
            sources = figure_sources(tool, spec, prop)
            if not sources:
                problems.append("%s: %r names no source, so nothing can vouch for it" % (
                    tool, prop["name"]))
                continue
            stated_by, missing = [], []
            for source in sources:
                repo = _repo_path(repos, source["repo"].split("/")[-1])
                if not os.path.isdir(repo):
                    problems.append("%s: no clone of %s to check %r against" % (
                        tool, source["repo"], prop["name"]))
                    continue
                run = subprocess.run(["git", "-C", repo, "show",
                                      "%s:%s" % (source["commit"], source["path"])],
                                     capture_output=True, text=True)
                if run.returncode != 0:
                    problems.append("%s: cannot read %s at %s for %r" % (
                        tool, source["path"], source["commit"][:7], prop["name"]))
                    continue
                said = statements(run.stdout, prop["name"], prop["value"])
                if prop.get("anchor"):
                    # An anchor that matches nothing is a failure, not a pass: it means
                    # the label moved and nobody is checking this figure any more.
                    if prop["anchor"].lower() not in run.stdout.lower():
                        problems.append("%s: %s no longer carries the anchor %r for %r, so the "
                                        "figure is unchecked" % (
                                            tool, source["path"], prop["anchor"], prop["name"]))
                        continue
                    said += anchored(run.stdout, prop["anchor"], prop["value"])
                # A file that states one figure two ways is a defect on its own, and it
                # is what let loghawk's structured block and its own table disagree
                # while the hub read the half that matched nothing.
                # The record is the source of truth and the page is generated from it, so the
                # page's own structured statement is what the hub is compared against. Prose is
                # only consulted for a page that carries no structured block at all: a page may
                # legitimately discuss a subset ("24 of the 25 captures") without contradicting
                # its own JSON-LD, and reading every number near the label as a claim about it
                # turned that into a false contradiction on 2027-01-02.
                structured = statements(run.stdout, prop["name"], prop["value"],
                                        structured_only=True)
                disagreeing = [s for s in (structured if structured else said)
                               if not states(s, prop["value"])]
                if disagreeing:
                    problems.append("%s: %s states %r as %r and also as %s; one of them is "
                                    "wrong and the hub cannot tell which" % (
                                        tool, source["path"], prop["name"], prop["value"],
                                        ", ".join(repr(d) for d in disagreeing[:3])))
                    continue
                if said or states(run.stdout, prop["value"]):
                    stated_by.append(source["path"])
                else:
                    missing.append(source["path"])
            if stated_by:
                if missing:
                    problems.append("%s: %r is stated by %s but not by %s, which is named as a "
                                    "source" % (tool, prop["name"], ", ".join(stated_by),
                                                ", ".join(missing)))
                else:
                    print("ok      %s: %r stated by %s" % (tool, prop["name"],
                                                           ", ".join(stated_by)))
            elif missing or sources:
                unvouched.append((prop["name"], prop["value"],
                                  ("not stated by " + ", ".join(missing)) if missing
                                  else "no readable source names it"))
        for name, value, where in unvouched:
            print("UNVOUCHED %s: %r = %r - %s" % (tool, name, value, where))
            problems.append("%s: no named source states %r = %r (looked at %s); the hub is the "
                            "only thing asserting it" % (tool, name, value, where))
    return problems


# A figure pin records the commit a published number came from. Nothing checked
# that the file it came from still says the same thing: the hub could publish a
# tool's numbers from a facts page that had been rewritten three commits later,
# which is the same silent drift as a console pin nobody measures. The budget is
# not a commit count - a tool may commit code all day without touching its facts -
# it is whether the source file itself changed after the pin.
# A hold is a stale pin that is knowingly stale, with the reason and the date.
PIN_HOLD: dict[str, tuple[str, str]] = {}


def _repo_path(repos: str, name: str) -> str:
    for candidate in (name, name.lower(), name.capitalize()):
        path = os.path.join(repos, candidate)
        if os.path.isdir(path):
            return path
    return os.path.join(repos, name)


def check_drift(tools: dict, repos: str) -> list[str]:
    """Fail when the file a published number came from has changed since its pin."""
    problems = []
    for tool, spec in tools.items():
        source = spec.get("source") or {}
        repo_name = (source.get("repo") or "").split("/")[-1]
        path, commit = source.get("path"), source.get("commit")
        if not (repo_name and path and commit):
            print("%s: no source pin to check" % tool)
            continue
        repo = _repo_path(repos, repo_name)
        if not os.path.isdir(repo):
            problems.append("%s: no clone of %s to check the pin against" % (tool, repo_name))
            continue
        # CI fetches; a local run can set SOCSUITE_NO_FETCH=1 and use the ref it
        # already has, so sixteen clones are not sixteen network round trips.
        if os.environ.get("SOCSUITE_NO_FETCH"):
            head = subprocess.run(["git", "-C", repo, "rev-parse", "origin/main"],
                                  capture_output=True)
            if head.returncode == 0:
                subprocess.run(["git", "-C", repo, "update-ref", "FETCH_HEAD",
                                head.stdout.decode().strip()], capture_output=True)
        fetch = subprocess.run(["git", "-C", repo, "fetch", "-q", "origin", "main"],
                               capture_output=True) if not os.environ.get("SOCSUITE_NO_FETCH") \
            else subprocess.CompletedProcess(args=[], returncode=0, stderr=b"")
        if fetch.returncode != 0:
            problems.append("%s: cannot read origin/main in %s (%s)" % (
                tool, repo_name, fetch.stderr.decode().strip()[:120]))
            continue
        behind = subprocess.run(["git", "-C", repo, "rev-list", "--count",
                                 "%s..FETCH_HEAD" % commit], capture_output=True)
        count = int(behind.stdout.decode().strip() or 0) if behind.returncode == 0 else -1
        diff = subprocess.run(["git", "-C", repo, "diff", "--quiet", commit, "FETCH_HEAD",
                               "--", path], capture_output=True)
        # git diff --quiet answers 1 for "these differ" and >1 for "I could not
        # compare". Reading any non-zero as "changed" reported every tool stale
        # on the first run, which is the failure mode this check exists to avoid.
        if diff.returncode > 1:
            problems.append("%s: cannot compare %s at %s with origin/main (%s)" % (
                tool, path, commit[:7], diff.stderr.decode().strip()[:120]))
            continue
        changed = diff.returncode == 1
        line = "%s: pin %s is %d commit%s behind, %s %s" % (
            tool, commit[:7], count, "" if count == 1 else "s", path,
            "has CHANGED since the pin" if changed else "is unchanged")
        if not changed:
            print("ok      " + line)
        elif tool in PIN_HOLD:
            held_on, why = PIN_HOLD[tool]
            print("held    " + line + " - held since %s: %s" % (held_on, why))
        else:
            print("STALE   " + line)
            problems.append("%s: the published figures came from %s at %s, and that file has "
                            "changed since; re-derive and re-pin" % (tool, path, commit[:7]))
    return problems


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--verify-repos")
    parser.add_argument("--verify-live", action="store_true")
    parser.add_argument("--check-drift", action="store_true",
                        help="fail when a pinned source file has changed since its pin")
    parser.add_argument("--check-states", action="store_true",
                        help="fail when no named source states a published figure")
    args = parser.parse_args()
    # --check-states and --check-drift add to --check; they are not alternatives to it. Until
    # 2026-12-31 they returned before the page comparison ran, so a run that passed both
    # checked the states and never looked at the page - and the planted-fault harness caught
    # it: sync_figures passed on a page whose number no longer matched its record. A flag that
    # silently turns another flag off is the same conflation as a check that reports the wrong
    # state, one layer down.
    extra = []
    repos_dir = (args.verify_repos or os.environ.get("SOCSUITE_REPOS")
                 or os.path.dirname(ROOT))
    if args.check_states:
        extra += check_states(load(), repos_dir)
    if args.check_drift:
        extra += check_drift(load(), repos_dir)
    if (args.check_states or args.check_drift) and not args.check:
        # A clean states run is a pass, not a usage error: the first cut of this returned only
        # when there were problems and fell through to parser.error otherwise, which turned
        # every clean --check-states run in the publish gate into exit 2.
        for problem in extra:
            print("  -", problem)
        return 1 if extra else 0
    if not (args.write or args.check):
        parser.error("pass --write, --check or --check-drift")

    tools = load()
    if args.write:
        html, changed = write(read(INDEX), tools)
        atomic_io.write_text(INDEX, html)
        print(f"wrote {changed} JSON-LD values in index.html from figures.json")
    if args.write:
        print("wrote %d hub row(s) to docs/hub-rows.json" % write_rows(tools))

    if args.check:
        problems = list(extra)
        for problem in extra:
            print("  -", problem)
        notes = []
        drift = []
        check_local(tools, problems)
        if args.verify_repos:
            check_repos(tools, args.verify_repos, problems)
        if args.verify_live:
            check_live(tools, problems, notes, drift)
        for note in notes:
            print("held    " + note)
        summary = os.environ.get("GITHUB_STEP_SUMMARY")
        for line in drift:
            print("drift   " + line)
            print("::warning title=pin drift::" + line)
            if summary:
                try:
                    with open(summary, "a", encoding="utf-8") as handle:
                        handle.write("- pin drift: " + line + "\n")
                except OSError:
                    pass
        if problems:
            print("figure drift:")
            for p in problems:
                print("  -", p)
            return 1
        print("figures agree across index.html, facts.html, llms.txt, README.md"
              + (" and the tool repositories" if args.verify_repos else "")
              + (" and the published pages" if args.verify_live else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
