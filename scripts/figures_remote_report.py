#!/usr/bin/env python3
"""Report the hub's figures against the owning repository's own figures.json.

The three shapes it separates, because they are different problems and only the
first is mechanical:

  1. the same number under a different label - the owning entry carries hub_name,
     and nothing else needs doing;
  2. a figure the hub publishes that the owning figures.json does not carry at all
     - the lane adds it with its file and keys, or says it is not theirs; a hub
     figure with no machine-checkable owner is the thing this exists to end, and
     it is suspect rather than merely unnamed: of the first three chased tonight,
     sakshi's benign captures read 0 where the file had carried 2 since the bench
     was built, loghawk's "web requests evaluated" was the labelled corpus size
     (61,065) rather than what the run evaluated (49,144), and chainfish's
     threshold-15 labels named a cutoff the tool no longer reports against. None of
     the figures that already had an owning entry was wrong;
  3. no figures.json in the repository at all.

A guard that reads a pinned commit can also call a right number wrong: figures.json
cited ioctrace at a commit where its collector-error count was 77, so the correct
114 read as unvouched until the citation moved to HEAD. That is the mirror of the
defect this exists to catch, and it teaches people to distrust the guard.

A hub tile that appears later with nothing behind it comes back as (2), which is
the failure worth having: an entry left unmapped on purpose means a fifth tile
cannot silently match something wrong.

Each tool publishes results/figures.json: every figure it stands behind, with the
file it lives in, the keys inside that file, and the value. This reads that file at
a pinned ref and requires three things:

  * the figure the hub publishes is named there, and the two values agree;
  * where the entry says it is derivable, resolving its keys in its own file gives
    the number it publishes - the entry's own `computed` field is not trusted,
    because an entry can be edited to agree with itself while the file disagrees
    (beaconhunter published 0.660 for precision, edited computed to match, and the
    owning file still held 0.656);
  * an entry with keys: [] and derivable: false is published but not recomputable;
    it is checked on value alone and named as such rather than skipped silently.

Read through the contents API pinned to a sha, never raw.githubusercontent.com:
that is CDN-cached for minutes, so a reader can see the previous file and report a
defect that does not exist.

    python3 scripts/figures_remote_report.py            # report
    python3 scripts/figures_remote_report.py --strict   # fail on drift
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import subprocess
import sys
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIGURES = os.path.join(ROOT, "figures.json")
API = "https://api.github.com/repos/%s/contents/%s?ref=%s"
NUMBER = re.compile(r"-?\d[\d,]*\.?\d*")


def token() -> str:
    env = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if env:
        return env.strip()
    path = "/workspace/.secrets/gh_token"
    if os.path.exists(path):
        return open(path).read().strip()
    run = subprocess.run(["git", "config", "--get", "remote.origin.url"], capture_output=True, text=True)
    raise SystemExit("no GitHub token in GITHUB_TOKEN, GH_TOKEN or /workspace/.secrets/gh_token")


def fetch(repo: str, path: str, ref: str, auth: str):
    url = API % (repo, path, ref)
    request = urllib.request.Request(url, headers={
        "Authorization": "Bearer " + auth,
        "Accept": "application/vnd.github+json",
        "User-Agent": "soc-suite-figure-check",
    })
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            body = json.load(response)
    except Exception as exc:                                    # noqa: BLE001
        return None, "%s %s at %s: %s" % (repo, path, ref[:7], exc)
    return base64.b64decode(body["content"]).decode("utf-8"), None


def head(repo: str, auth: str) -> str:
    """The commit the default branch is at right now, resolved to a sha.

    The citation is a file at HEAD, not a commit: a figure's provenance commit
    ages the moment the repository moves, and a reader pinned to it sees a file
    from days ago. Resolving HEAD to a sha keeps one run self-consistent while
    staying current.
    """
    request = urllib.request.Request("https://api.github.com/repos/%s/commits?per_page=1" % repo,
                                     headers={"Authorization": "Bearer " + auth,
                                              "Accept": "application/vnd.github+json",
                                              "User-Agent": "soc-suite-figure-check"})
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)[0]["sha"]


def resolve(document, keys):
    """Every key in the entry, as a list of values."""
    values = []
    for key in keys:
        node = document
        for part in key.split("."):
            if isinstance(node, dict) and part in node:
                node = node[part]
            elif isinstance(node, list) and part.isdigit() and int(part) < len(node):
                node = node[int(part)]
            else:
                return None
        values.append(node)
    return values


def states(hub_value: str, owning_value: str) -> bool:
    """Does the hub's phrasing state the number the owning repository publishes?

    The hub writes a figure as a sentence where it has to: "18,825 in 1,322 files"
    against an owning entry of "18,825", or "87 of 18,825 (0.5%) across 699
    ordinary files - a count with its denominator, not a rate" against "87". The
    rule is that every number in the owning value appears in the hub's, with the
    rounding shown - not that the strings are equal, which would forbid the hub
    from ever explaining a figure.
    """
    if hub_value.strip() == owning_value.strip():
        return True
    owning = NUMBER.findall(owning_value)
    if not owning:
        return owning_value.strip() in hub_value
    shown = NUMBER.findall(hub_value)
    for want in owning:
        if not any(agrees(text, float(want.replace(",", ""))) and
                   abs(float(text.replace(",", "")) - float(want.replace(",", ""))) <=
                   0.5 * (10 ** -(len(text.split(".")[1]) if "." in text else 0))
                   for text in shown):
            return False
    return True


def agrees(published: str, computed) -> bool:
    """Does a published string state a computed number, allowing shown rounding?

    "2,161" agrees with 2161.4 because the string shows no decimals. "18,826"
    does not agree with 18,825: the difference is larger than the rounding shown.
    A string comparison fails on every legitimate rounding; a bare float
    comparison accepts 18,825.6 published as 18,826.
    """
    if computed is None:
        return True
    shown = NUMBER.findall(published)
    if len(shown) != 1:
        return True                       # a compound value: compared as text instead
    text = shown[0].replace(",", "")
    decimals = len(text.split(".")[1]) if "." in text else 0
    try:
        number = float(text)
    except ValueError:
        return True
    tolerance = 0.5 * (10 ** -decimals)
    return abs(number - float(computed)) <= tolerance


def normalisation_kind(hub_text: str, own_text: str) -> str:
    """Say why a hub value and an owning value that state the same number are not equal strings.

    The order of the tests is the point. A percentage on the hub is a unit change only when
    the owning field holds the fraction it came from. When the owning field already holds a
    count, the percentage is a rate printed beside that count and the match is phrasing. A
    classifier that tests for a percent sign first called overmatch's "87 of 18,825 (0.5%)"
    a unit change against an owning 87, which reads as the lane having pre-multiplied its own
    field - an accusation about a lane's work made by a string match.
    """
    hub_numbers, own_numbers = NUMBER.findall(hub_text), NUMBER.findall(own_text)
    if "%" in hub_text and "%" not in own_text:
        try:
            fraction = float(own_numbers[0].replace(",", ""))
        except (IndexError, ValueError):
            fraction = None
        if fraction is not None and abs(fraction) <= 1:
            return ("a percentage from a fraction (the owning field holds %s, the page prints "
                    "%s); the page does the multiplication, not the lane" % (own_text, hub_text))
        return "compound phrasing: the page states the owning number and a rate beside it"
    if hub_numbers and own_numbers and len(hub_numbers) == len(own_numbers):
        return "rounding to the digits the page shows"
    return "compound phrasing: the page states the owning number inside a sentence"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--strict", action="store_true",
                        help="exit non-zero on drift; the report alone never fails a build")
    args = parser.parse_args(argv)
    auth = token()

    hub = json.load(open(FIGURES, encoding="utf-8"))["tools"]
    problems, checked, uncomputable, missing, normalised, hub_owned = [], 0, [], [], [], []

    for tool, spec in sorted(hub.items()):
        source = spec.get("source") or {}
        repo = source.get("repo")
        if not repo:
            continue
        try:
            ref = head(repo, auth)
        except Exception as exc:                                # noqa: BLE001
            problems.append("%s: cannot resolve HEAD: %s" % (repo, exc))
            continue
        remote_text, error = fetch(repo, "results/figures.json", ref, auth)
        if error:
            problems.append(error)
            continue
        remote = json.loads(remote_text)
        by_name = {entry["name"]: entry for entry in remote.get("figures") or []}
        for figure in spec["jsonld"]:
            if figure.get("hub_owned"):
                # The hub's own measurement, run here rather than published by the
                # tool: dastavej's independent memory re-run is the case. It is not
                # a missing entry and must not be counted as one - it is a different
                # kind of number and the page should show whose it is.
                hub_owned.append("%s: %r is the hub's own measurement (%s)"
                                 % (tool, figure["name"], figure.get("how") or "run here"))
                continue
            entry = by_name.get(figure["name"])
            if entry is None:
                missing.append("%s: %r is on the hub but not in %s's figures.json"
                               % (tool, figure["name"], repo.split("/")[-1]))
                continue
            checked += 1
            if not states(str(figure["value"]), str(entry["value"])):
                problems.append("%s: %r publishes %r on the hub; %s says %r"
                                % (tool, figure["name"], figure["value"],
                                   remote.get("tool", tool), entry["value"]))
                continue
            if str(figure["value"]).strip() != str(entry["value"]).strip():
                # A match that needed a step is said out loud: a comparison that
                # silently converts units is a comparison nobody can audit. The
                # commonest is a fraction in the owning field and a percentage on
                # the page (0.0179 against 1.8%), which is a form difference, not a
                # value disagreement, and it is normalised here rather than by the
                # lane pre-multiplying its own field.
                hub_text, own_text = str(figure["value"]), str(entry["value"])
                kind = normalisation_kind(hub_text, own_text)
                normalised.append("%s: %r matched after normalising %r against %r - %s"
                                  % (tool, figure["name"], hub_text, own_text, kind))
            keys = entry.get("keys") or []
            if not keys or entry.get("derivable") is False:
                uncomputable.append("%s: %r is published but not recomputable (%s)"
                                    % (tool, figure["name"], entry.get("note") or "no keys"))
                continue
            document_text, error = fetch(repo, entry["file"], ref, auth)
            if error:
                problems.append(error)
                continue
            values = resolve(json.loads(document_text), keys)
            if values is None:
                problems.append("%s: %r names %s in %s, and that key no longer resolves"
                                % (tool, figure["name"], keys, entry["file"]))
                continue
            total = sum(v for v in values if isinstance(v, (int, float)))
            if not agrees(str(entry["value"]), total):
                problems.append("%s: %r publishes %r; %s resolves %s in %s to %s"
                                % (tool, figure["name"], entry["value"], keys,
                                   entry["file"], total))

    report = {"checked": checked, "normalised": normalised, "hub_owned": hub_owned,
              "problems": problems, "not_recomputable": uncomputable,
              "not_in_owning_file": missing}
    if args.json:
        print(json.dumps(report, indent=1))
    else:
        print("%d figure(s) checked against their owning repository's figures.json at the pinned ref"
              % checked)
        for line in hub_owned:
            print("hub   " + line)
        for line in normalised:
            print("norm  " + line)
        for line in uncomputable:
            print("note  " + line)
        for line in missing:
            print("ABSENT " + line, file=sys.stderr)
        for line in problems:
            print("DRIFT " + line, file=sys.stderr)
    return 1 if (args.strict and (problems or missing)) else 0


if __name__ == "__main__":
    raise SystemExit(main())
