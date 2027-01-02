#!/usr/bin/env python3
"""Copy the three engines into the hub console, from pinned commits, with hashes.

The hub's one-console page runs LogHawk, BeaconHunter and PhishScope in the tab,
and it must run the engines those repositories actually ship. GitHub Pages sends
no CORS headers, so the page cannot fetch them from the tool sites at runtime;
they are copied here at build time instead, and the copy is pinned to a commit
and recorded by hash.

That pin is the whole point. PhishScope's CI caught a vendored copy of its
analyzer drifting from the package by comparing bytes, and a hub that quietly
ran an engine three versions old would be the worst version of this page: it
would look like the suite working while it measured something else.

    python3 scripts/build_console.py            # copy, hash, write the manifest
    python3 scripts/build_console.py --check    # fail if a copy is not its pin

Every file is read out of git at the pinned commit (`git show <commit>:<path>`),
not off the working tree, so an uncommitted edit in a sibling clone cannot leak
into the published console.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

try:                                     # run as a script, or imported as a module
    import atomic_io
except ImportError:                      # imported from the repository root
    import sys as _sys, os as _os
    _sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
    import atomic_io

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "console", "engines")
MANIFEST = os.path.join(OUT, "manifest.json")
# Where the three repositories are cloned. Locally they sit beside this one; CI
# clones them somewhere else and points here, because a check that silently skips
# when it cannot see its sources is the failure mode this whole file exists to
# prevent.
SIBLING = os.environ.get("SOCSUITE_REPOS") or os.path.dirname(ROOT)

# tool -> (repository directory, pinned commit, files to copy)
#
# A pin is only worth what its provenance says, so each entry records when it was
# moved and what it was moved past. A pin with no date is a number with no story.
#
#   loghawk      2026-12-27  a94a69c -> 1887d10, 49 commits, moved to pick up the
#                            two new rules and the 66-rule re-measure.
#   loghawk      2026-12-31  45b9ebc -> 7528b9e, 31 commits, out of a hold rather than a
#                            routine move: the tool reconciled its ATT&CK figures after adding
#                            a rule, and this is the first sha that is green with facts.html,
#                            MEASUREMENTS.md and eval/results.json all stating 1.8. The hold
#                            was released by that condition, not by the field being moved.
#   phishscope   2026-12-27  afe2faa -> a1f4b61, the commit that excludes the authentication
#                            pass from the fit and re-scores everything, pinned once the model
#                            was called settled. The first attempt at this re-pin shipped a copy
#                            missing campaign.py and dom.py and the tab died with
#                            "cannot import name 'campaign'", because the file list below is
#                            kept by hand. --check could not see it: a hash check compares the
#                            bytes it copied against the same list it copied from, which is
#                            self-consistent and still wrong. smoke_import() now loads the copy.
#   beaconhunter 2026-12-27  8485cbe -> 15a2532, after its owner rebuilt docs/demo/beaconhunter.zip
#                            from the committed tree (3a15af2) and added scripts/check_demo_zip.py
#                            to compare the zip against the repository file by file.
#
# Three shapes of the same failure have been hit here in one night, and every one of
# them was an artefact that differed from what it claimed to be: a stale pin (LogHawk
# 49 commits old, passing --check), a stale cache (a hand-kept cache version hiding a
# fix), and a short file list (the PhishScope copy that could not import). A hash
# check cannot see any of the three; only loading the thing can.
PINS = {
    "loghawk": ("loghawk", "7528b9e", ["engine-bundle.json"]),
    "beaconhunter": ("beaconhunter", "780c10e", ["docs/demo/beaconhunter.zip"]),
    # phishscope 2027-01-01  88abd5e -> 67080fe: the engine's file set changed, not just its
    # bytes. explain.py left the shipped engine and params.py and redact.py arrived; the hub
    # console's worker still imported `from phishscope import explain`, so the tab answered
    # "cannot import name 'explain' from 'phishscope'" until that line was changed to the
    # engine's own report.render_text. Found by driving the new engine, not by reading it.
    "phishscope": ("PhishScope", "67080fe54bb9ff21dc98fc61b54f55599c92ab17", [
        "docs/engine/__init__.py", "docs/engine/analyzer.py", "docs/engine/attachments.py",
        "docs/engine/auth.py", "docs/engine/campaign.py", "docs/engine/content.py",
        "docs/engine/dnsq.py", "docs/engine/dom.py",
        "docs/engine/eml.py", "docs/engine/htmlscan.py",
        "docs/engine/intel.py", "docs/engine/params.py", "docs/engine/redact.py",
        "docs/engine/report.py", "docs/engine/scoring.py", "docs/engine/urls.py",
        "docs/engine/weights.json",
    ]),
}


def git(repo: str, *args: str) -> bytes:
    run = subprocess.run(["git", "-C", repo, *args], capture_output=True)
    if run.returncode != 0:
        message = run.stderr.decode().strip()
        # A pin that no ref keeps alive is the one failure here with a fix that
        # is not obvious from git's own words, so it gets said in plain words.
        for arg in args:
            sha = arg.split(":")[0]
            if 7 <= len(sha) <= 40 and all(c in "0123456789abcdef" for c in sha):
                reachable = subprocess.run(
                    ["git", "-C", repo, "cat-file", "-e", sha + "^{commit}"],
                    capture_output=True).returncode == 0
                if not reachable:
                    raise SystemExit(
                        "%s: the pinned commit %s is not reachable from any ref, so a clone "
                        "cannot read it. A pin must be a commit main still reaches, or a "
                        "content digest; re-pin and re-run." % (repo, sha))
        raise SystemExit("%s: git %s failed: %s" % (repo, " ".join(args), message))
    return run.stdout


FIGURES = os.path.join(ROOT, "figures.json")
PROVEN = os.path.join(ROOT, "console", "PROVEN.json")


def pin_disagreements() -> list:
    """One console pin is recorded four times; this refuses to publish while they differ.

    PINS here, console/engines/manifest.json, console/PROVEN.json and figures.json all name
    the commit a console was built from. Twice on 2026-12-30 three of the four moved and the
    fourth did not, and the only thing that noticed was a check that ran afterwards - which
    means a half-move is published as a page whose pin and figures describe different commits.
    A detector is a backstop, not a plan, so the generator refuses instead: a pin move goes
    through scripts/move_pin.py, which writes all four together, and a hand edit of this table
    now stops at the next build rather than at the next audit.
    """
    problems = []
    try:
        figures = json.load(open(FIGURES, encoding="utf-8")).get("tools", {})
    except (OSError, ValueError):
        return ["figures.json could not be read, so the pins cannot be compared"]
    try:
        proven = json.load(open(PROVEN, encoding="utf-8")).get("consoles", {})
    except (OSError, ValueError):
        proven = {}
    for tool, (_directory, commit, _files) in PINS.items():
        others = {"figures.json": (figures.get(tool) or {}).get("source", {}).get("commit", ""),
                  "console/PROVEN.json": (proven.get(tool) or {}).get("commit", "")}
        for where, other in others.items():
            if not other:
                continue
            if not (commit.startswith(other) or other.startswith(commit)):
                problems.append("%s: this file pins %s and %s says %s"
                                % (tool, commit[:8], where, other[:8]))
    return problems


def pinned_bytes(repo: str, commit: str, path: str) -> bytes:
    return git(repo, "show", "%s:%s" % (commit, path))


def target(tool: str, path: str) -> str:
    """Where a copied file lives under console/engines/ - the tool's own shape."""
    if tool == "phishscope":
        return os.path.join(OUT, tool, os.path.basename(path))
    return os.path.join(OUT, tool, os.path.basename(path))


def build() -> dict:
    disagreements = pin_disagreements()
    if disagreements:
        raise SystemExit(
            "build_console: the console pin disagrees with the records beside it:\n  "
            + "\n  ".join(disagreements)
            + "\n  Move the pin with scripts/move_pin.py <tool> <commit> --console --sha <bundle>, "
              "which writes all four records together, rather than editing the table here.")
    manifest = {}
    for tool, (directory, commit, files) in PINS.items():
        repo = os.path.join(SIBLING, directory)
        entry = {"commit": commit, "files": []}
        for path in files:
            data = pinned_bytes(repo, commit, path)
            dest = target(tool, path)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, "wb") as handle:
                handle.write(data)
            entry["files"].append({
                "source": path,
                "path": os.path.relpath(dest, OUT),
                "sha256": hashlib.sha256(data).hexdigest(),
                "bytes": len(data),
            })
        # A copy that is not exactly the listed files is the same defect as a build record that
        # does not list exactly what is served: explain.py stayed in the PhishScope copy after the
        # engine stopped shipping it, and the copy would have carried a module the pin never had.
        # Prune, do not overlay.
        keep = {os.path.relpath(entry_file["path"], tool) for entry_file in entry["files"]}
        root = os.path.join(OUT, tool)
        for dirpath, _dirnames, filenames in os.walk(root):
            for name in filenames:
                rel = os.path.relpath(os.path.join(dirpath, name), root)
                if rel not in keep:
                    os.remove(os.path.join(dirpath, name))
                    print("pruned %s/%s, which the pin no longer carries" % (tool, rel))
        manifest[tool] = entry
    # Through atomic_io: the manifest is what the console page loads its engines from, and a
    # kill between truncate and fill would leave it short rather than missing.
    atomic_io.write_text(MANIFEST, json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    return manifest


def artefact_problems(tool: str, repo: str, commit: str, copied: bytes) -> list:
    """Does the artefact inside the pin match the source at that pin?

    A pinned commit can still contain a stale build artefact: BeaconHunter's demo
    zip was committed before the explainer was fixed, so the console kept printing
    the arithmetic that contradicted the score even though the package beside it was
    correct. Comparing the zip's bytes with the pinned commit only proves the pin is
    honest; this compares what is *inside* the artefact with the source it claims to
    carry, which is the thing a reader actually runs.
    """
    import io
    import zipfile

    problems = []
    if tool == "beaconhunter":
        try:
            archive = zipfile.ZipFile(io.BytesIO(copied))
        except zipfile.BadZipFile:
            return ["%s: the demo zip does not open" % tool]
        for name in archive.namelist():
            if not name.endswith(".py"):
                continue
            try:
                pinned = pinned_bytes(repo, commit, name)
            except SystemExit:
                problems.append("%s: %s is in the zip but not at %s" % (tool, name, commit))
                continue
            if archive.read(name) != pinned:
                problems.append("%s: %s inside the zip is not the file at %s"
                                % (tool, name, commit))
    elif tool == "loghawk":
        import json as jsonmod
        try:
            bundle = jsonmod.loads(copied.decode("utf-8"))
        except ValueError:
            return ["%s: the engine bundle does not parse" % tool]
        for path, text in (bundle.get("files") or {}).items():
            try:
                pinned = pinned_bytes(repo, commit, path)
            except SystemExit:
                problems.append("%s: %s is in the bundle but not at %s" % (tool, path, commit))
                continue
            if pinned.decode("utf-8", "replace") != text:
                problems.append("%s: %s inside the bundle is not the file at %s"
                                % (tool, path, commit))
    return problems


def smoke_import(tool: str) -> str | None:
    """Load the copied package in a subprocess. None when it imports, else why.

    A hash check compares the bytes it copied against the same list it copied from,
    which is self-consistent and can still be wrong. On 2026-12-27 the PhishScope
    copy was pinned to a commit whose engine had grown campaign.py and dom.py, the
    hand-kept list did not name them, --check passed, and the live tab answered every
    file with "cannot import name 'campaign'". The copy has to be loaded, not hashed.
    """
    source = os.path.join(OUT, tool)
    if not os.path.isdir(source):
        return None
    with tempfile.TemporaryDirectory() as tmp:
        shutil.copytree(source, os.path.join(tmp, tool))
        run = subprocess.run(
            [sys.executable, "-c",
             "import sys; sys.path.insert(0, %r); import %s.analyzer" % (tmp, tool)],
            capture_output=True, text=True)
        if run.returncode != 0:
            tail = (run.stderr or run.stdout).strip().splitlines()
            return tail[-1] if tail else "import failed"
    return None


def uncommitted(manifest: dict) -> list[str]:
    """Manifest paths that are not in HEAD.

    The manifest is the page's claim about what it serves. A path listed there and
    never committed is worse than a short list, because it looks verified: on
    2026-12-27 campaign.py and dom.py were copied, hashed, written into the manifest
    and never staged - every commit that night used -a, which stages modifications
    and not new files - so the live tab asked for a file that was not in the
    repository and got a 404. This check reads the repository, not the working tree.
    """
    problems = []
    for tool, entry in sorted(manifest.items()):
        for item in entry.get("files", []):
            path = item.get("path")
            if not path:
                continue
            committed = os.path.join(os.path.relpath(OUT, ROOT), path).replace(os.sep, "/")
            run = subprocess.run(["git", "-C", ROOT, "cat-file", "-e", "HEAD:%s" % committed],
                                 capture_output=True)
            if run.returncode != 0:
                problems.append("%s: %s is in the manifest but not committed at HEAD" % (tool, path))
    return problems


def check() -> int:
    problems = list(pin_disagreements())
    missing = [directory for directory, _, _ in PINS.values()
               if not os.path.isdir(os.path.join(SIBLING, directory))]
    if missing:
        # Exit 2, not 1: drift and "cannot look" are different answers, and CI
        # must not read the second as the first.
        print("cannot verify the pins: %s not cloned under %s.\n"
              "Set SOCSUITE_REPOS to the directory holding the three repositories, "
              "or clone them beside this one." % (", ".join(missing), SIBLING),
              file=sys.stderr)
        return 3
    try:
        with open(MANIFEST, encoding="utf-8") as handle:
            manifest = json.load(handle)
    except OSError:
        print("console/engines/manifest.json is missing; run scripts/build_console.py",
              file=sys.stderr)
        return 1
    for problem in uncommitted(manifest):
        problems.append(problem)
    for tool, (directory, commit, files) in PINS.items():
        repo = os.path.join(SIBLING, directory)
        entry = manifest.get(tool)
        if not entry:
            problems.append("%s: missing from the manifest" % tool)
            continue
        if entry.get("commit") != commit:
            problems.append("%s: manifest pins %s, this build pins %s"
                            % (tool, entry.get("commit"), commit))
        recorded = {item["source"]: item for item in entry.get("files", [])}
        for path in files:
            want = pinned_bytes(repo, commit, path)
            item = recorded.get(path)
            if not item:
                problems.append("%s: %s is not in the manifest" % (tool, path))
                continue
            if item["sha256"] != hashlib.sha256(want).hexdigest():
                problems.append("%s: %s does not match its pin %s" % (tool, path, commit))
            copied = os.path.join(OUT, item["path"])
            try:
                with open(copied, "rb") as handle:
                    have = handle.read()
            except OSError:
                problems.append("%s: %s is missing from the console" % (tool, item["path"]))
                continue
            if have != want:
                problems.append("%s: %s differs from %s at %s"
                                % (tool, item["path"], path, commit))
        for problem in artefact_problems(tool, repo, commit, have):
            problems.append(problem)
        # A Python engine is a package the page imports; hashing its files proves the
        # bytes match the pin, not that the set is complete. Only packages get this.
        if os.path.exists(os.path.join(OUT, tool, "__init__.py")):
            reason = smoke_import(tool)
            if reason:
                problems.append("%s: the copied package does not import - %s" % (tool, reason))
    if problems:
        for problem in problems:
            print("drift: %s" % problem, file=sys.stderr)
        return 1
    total = sum(item["bytes"] for entry in manifest.values() for item in entry["files"])
    print("console engines match their pins (%d files, %.1f MB)"
          % (sum(len(entry["files"]) for entry in manifest.values()), total / 1e6))
    return 0


# How far behind origin/main a pin may sit before this check fails. A hash check
# cannot see this: on 2026-12-27 the console passed --check while running an
# engine 49 commits old, missing a rule the tool's own page advertised. The
# budget is per tool and sits beside the pin, because how fast a tool moves is a
# property of that tool.
# The pin budget is measured in DAYS, not commits. On 2026-12-30 the sixteen pinned tools sat
# between 0 and 164 commits behind while every one of them published code from the previous day
# or two: vajra was 164 commits behind with its pin from today, and a 15-commit budget had just
# gone red on phishscope at 16. A commit count measures how busy a lane was, not whether the hub
# is stale, and a tripwire that fires on healthy activity gets raised until it means nothing.
#
# Lag is the committer date of origin/main's head minus the committer date of the pinned commit:
# how far behind in time the published code is. A tool whose pin is its own head reads 0 and can
# never fire, however busy or idle it is. What this deliberately does not catch: a repo that has
# not moved at all but whose pin is ancient - if the tool has not changed, the published numbers
# are still its numbers, and the staleness checks own the question of whether they are current.
PIN_BUDGET_DAYS = 5
PIN_BUDGET: dict[str, int] = {}   # per-tool override, in days, for a tool that needs longer

# A hold is a pin that is knowingly behind, with the reason and the date. It is
# printed on every run, so a hold cannot quietly become the normal state: the
# check keeps saying out loud which tool is behind and why. Removing a hold is
# what makes the budget bite again.
# Released 2026-12-27, reasons kept so the record survives the hold:
#   beaconhunter - held while docs/demo/beaconhunter.zip carried a beacon.py that was not
#                  the file at its own commit; released when 3a15af2 rebuilt the zip from
#                  HEAD and added scripts/check_demo_zip.py to prove it.
#   phishscope   - held while its model was re-scored with the authentication codes excluded
#                  from the fit; released when the owner called a1f4b61 settled.
# A hold is a pin that is knowingly behind its budget. It has to say what releases it,
# and it expires: a hold with no age limit becomes the exempt bin, and entries accumulate
# until most of the pins are held and the budget means nothing. Fourteen days, then the
# check fails again with "this hold has expired" - renew it by arguing it again or release
# it by doing the work.
HOLD_MAX_AGE_DAYS = 14

PIN_HOLD: dict[str, dict] = {

    # pramana's hold came off on 2027-01-01 at the ceiling it named: its set had not
    # settled, and a hold is honest for hours and unhelpful for days - at 16 against 20
    # the number had stopped being a measurement of the tool and become a measurement of
    # when the pin was taken. Re-pinned to b7e1d65 and re-measured there: 20 of 20 planted
    # caught, 9 of 9 normal clean, 10 checks, 4 identical runs. The page sentence and the
    # ceiling came off with the entry.
    # loghawk's hold came off on 2026-12-31, released by the condition it named rather than by
    # the field being moved: 7528b9e is green (ci, container and pages all passed on it) and its
    # facts.html, MEASUREMENTS.md and eval/results.json all state 1.8 for the ATT&CK alerts per
    # 1,000. The pin moved with it, so the hub now serves the number the tool produces.
    # The lane that made the numbers green could not move this pin: the pin lives in this
    # repository, and one writer per repository is the rule that keeps two commits from
    # disagreeing about the same figure.

    # Both earlier holds came off on 2026-12-29 after a two-input drive each, of different
    # kinds, with the evidence in PROVEN.json:
    #   loghawk      - attack (300-line OpenSSH auth.log) and clean (73-event Windows
    #                  Security capture); released at 0f627ab.
    #   beaconhunter - attack (the DNS tunnel, 76.7) and clean (587 packets of mDNS,
    #                  0 findings, uploaded through Load pcap); released at c735858.
    # The loghawk hold of 2026-12-30 came off the same day: it existed because the pin move
    # looked blocked on re-capturing two hero images, and the image claims now compare the
    # pinned files' hashes rather than the commit name, so there was nothing to re-capture.
    # Its pin moved to 4d2ce74f over the same bundle and sat 1 commit behind, inside budget.
}


def _commit_date(repo: str, ref: str):
    """The committer date of a ref, as a date, or None when it cannot be read."""
    try:
        raw = git(repo, "show", "-s", "--format=%cs", ref).decode().strip()
        return datetime.date.fromisoformat(raw)
    except (SystemExit, ValueError):
        return None


def check_distance(repos_root: str | None = None, pins: dict | None = None,
                   budget: dict | None = None, holds: dict | None = None) -> int:
    """Fail when a pin has fallen further behind origin/main than its budget, in days.

    Needs the network, so it runs in CI rather than in every local check. It
    prints the count it saw whether it passes or fails, so a failure explains
    itself without anyone going to look.

    The arguments exist so a test can point this at throwaway repositories and
    watch it fail. A budget check that has only ever printed "ok" is a check
    nobody has seen work, which is how a red build sat unnoticed for fourteen
    runs on 2026-12-28. The defaults are the real pins.
    """
    repos_root = SIBLING if repos_root is None else repos_root
    pins = PINS if pins is None else pins
    budget = PIN_BUDGET if budget is None else budget
    holds = PIN_HOLD if holds is None else holds
    failures = 0
    for tool, (directory, commit, _files) in pins.items():
        repo = os.path.join(repos_root, directory)
        allowance = budget.get(tool, PIN_BUDGET_DAYS)
        try:
            shallow = git(repo, "rev-parse", "--is-shallow-repository").decode().strip() == "true"
            fetch = ["fetch", "-q", "origin", "main"]
            if shallow:
                fetch.insert(1, "--deepen=500")
            git(repo, *fetch)
        except SystemExit as exc:
            print("%s: cannot read origin/main here (%s); distance not checked" % (tool, exc))
            failures += 1
            continue
        count = int(git(repo, "rev-list", "--count", "%s..FETCH_HEAD" % commit).decode().strip())
        pin_date = _commit_date(repo, commit)
        head_date = _commit_date(repo, "FETCH_HEAD")
        lag = (head_date - pin_date).days if (pin_date and head_date) else 0
        today = datetime.date.today()
        pin_age = (today - pin_date).days if pin_date else 0
        head_age = (today - head_date).days if head_date else 0
        # The commits and the days are printed together on every run, green or red: a number
        # that only appears when it fails is a number nobody has seen before the day it matters.
        line = "%s: pin %s is %d commit%s and %d day%s behind origin/main (budget %d days)" % (
            tool, commit[:7], count, "" if count == 1 else "s",
            lag, "" if lag == 1 else "s", allowance)
        if lag <= allowance:
            print("ok      " + line)
        elif tool in holds:
            hold = holds[tool]
            held_on = hold.get("held_since", "")
            why = hold.get("reason", "")
            releases = hold.get("unblocked_by", "")
            if not why or not releases:
                print("HOLD    " + line + " - the hold does not say why and what releases it")
                failures += 1
                continue
            try:
                age = (datetime.date.today() - datetime.date.fromisoformat(held_on)).days
            except ValueError:
                print("HOLD    " + line + " - held_since %r is not a date" % (held_on,))
                failures += 1
                continue
            # A hold is made against the commit the tool was at when someone decided. If the
            # tool has moved since, the decision was about different code and has to be made
            # again - otherwise a hold made once covers every later commit nobody looked at.
            against = str(hold.get("against", ""))
            head = git(repo, "rev-parse", "FETCH_HEAD").decode().strip()
            if not against:
                print("HOLD    " + line + " - the hold does not name the commit it was made "
                      "against, so it cannot go stale")
                failures += 1
                continue
            if not head.startswith(against):
                print("ASK     " + line + " - this hold was made against %s and the tool has "
                      "moved to %s: decide again against the new commit"
                      % (against[:7], head[:7]))
                failures += 1
                continue
            if age > HOLD_MAX_AGE_DAYS:
                print("EXPIRED " + line + " - held since %s (%d days), past the %d-day limit: "
                      "this hold has expired, re-argue it or release it"
                      % (held_on, age, HOLD_MAX_AGE_DAYS))
                failures += 1
                continue
            print("held    " + line + " - held since %s (%d days): %s; releases when %s"
                  % (held_on, age, why, releases))
        else:
            # Six days of lag is two different situations and only one of them is a problem: the
            # tool moved on and the pin did not follow, or the pin was made long ago and nothing
            # has moved since. Say which, because the responses differ - re-pin, or notice that
            # the pin is simply old.
            if head_age <= 2:
                why = "the tool has moved on: re-pin it or record a hold"
            else:
                why = ("the pin was made %d days ago and the tool has not moved for %d days: "
                       "nothing is chasing it, so the pin is simply old" % (pin_age, head_age))
            print("BEHIND  " + line + " - " + why)
            failures += 1
    return 1 if failures else 0


HOLD_RECORD = os.path.join(ROOT, "console", "pin-holds.json")


def budget_days(tool: str) -> int:
    return PIN_BUDGET.get(tool, PIN_BUDGET_DAYS)


def write_hold_record() -> None:
    """Write the holds to a committed file, not just to a build log.

    A hold printed only to stdout is a record nobody reads: on 2026-12-28 the
    loghawk hold existed as a dict in this file and a line in the CI log, and a
    reader looking at the hub could not tell the pin was behind or why. The
    record lives beside PROVEN.json, is regenerated by this script, and says
    what the check will say at the next run.
    """
    record = {
        "_comment": "Generated by scripts/build_console.py from PIN_HOLD - do not edit by hand. "
                    "A hold is a pin that is knowingly behind its budget, with the date it was "
                    "held and the reason. The check prints the same thing on every run; this "
                    "file is where a reader can find it. Deleting an entry here does nothing: "
                    "remove it from PIN_HOLD to release the hold.",
        "budgets": PIN_BUDGET,
        "holds": {
            tool: {"held_since": hold.get("held_since", ""), "reason": hold.get("reason", ""),
                   "unblocked_by": hold.get("unblocked_by", ""),
                   "budget_days": budget_days(tool),
                   "max_age_days": HOLD_MAX_AGE_DAYS}
            for tool, hold in sorted(PIN_HOLD.items())
        },
    }
    atomic_io.write_text(HOLD_RECORD, json.dumps(record, indent=1, sort_keys=True) + "\n")


DISTANCE_RECORD = os.path.join(ROOT, "console", "pin-distance.json")


def measure_distance(repos_root: str | None = None, pins: dict | None = None) -> dict:
    """How far each pin sits behind origin/main, as a record the page can state.

    The gate compares the hub with the commit it names; this is the other half - a reader who can
    see "pinned at 5cf0f78, 12 commits behind, measured 2027-01-01" learns more than a red build
    learns, and the hub stops being blocked by work it does not own. It carries when it was
    measured because a distance without a date is a claim about a moving target the reader cannot
    date.
    """
    repos_root = SIBLING if repos_root is None else repos_root
    pins = PINS if pins is None else pins
    rows: dict = {}
    # The console pins three engines; the hub prints figures for sixteen tools. A distance record
    # that covered only the three would leave the reader of the other thirteen with a number and no
    # date, so every tool figures.json carries a source for is measured here.
    wanted = {tool: (directory, commit) for tool, (directory, commit, _f) in pins.items()}
    try:
        doc = json.load(open(os.path.join(ROOT, "figures.json"), encoding="utf-8"))["tools"]
    except (OSError, ValueError, KeyError):
        doc = {}
    for tool, spec in doc.items():
        source = spec.get("source") or {}
        commit = source.get("commit") or ""
        repo_name = (source.get("repo") or "").split("/")[-1] or tool
        if tool not in wanted and commit:
            wanted[tool] = (repo_name, commit)
    for tool, (directory, commit) in sorted(wanted.items()):
        repo = os.path.join(repos_root, directory)
        try:
            shallow = git(repo, "rev-parse", "--is-shallow-repository").decode().strip() == "true"
            fetch = ["fetch", "-q", "origin", "main"]
            if shallow:
                fetch.insert(1, "--deepen=500")
            git(repo, *fetch)
            head = git(repo, "rev-parse", "FETCH_HEAD").decode().strip()
            count = int(git(repo, "rev-list", "--count", "%s..FETCH_HEAD" % commit).decode().strip())
            pin_date = _commit_date(repo, commit)
            head_date = _commit_date(repo, "FETCH_HEAD")
        except (SystemExit, ValueError, TypeError) as exc:
            rows[tool] = {"pin": commit, "head": "", "commits": None,
                          "unreadable": "%s: %s" % (type(exc).__name__, exc)}
            continue
        rows[tool] = {
            "pin": commit,
            "head": head,
            "commits": count,
            "days": (head_date - pin_date).days if (pin_date and head_date) else None,
        }
    return {
        "generated_by": "scripts/build_console.py --write-distance",
        "measured_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tools": rows,
    }


def write_distance() -> int:
    record = measure_distance()
    atomic_io.write_text(DISTANCE_RECORD, json.dumps(record, indent=1, sort_keys=True) + "\n")
    behind = [t for t, r in record["tools"].items() if r.get("commits")]
    print("measured %d pin(s) against origin/main, %d of them behind, at %s; wrote %s"
          % (len(record["tools"]), len(behind), record["measured_at"],
             os.path.relpath(DISTANCE_RECORD, ROOT)))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--check-distance", action="store_true",
                        help="fail when a pin is further behind origin/main than its budget")
    parser.add_argument("--write-distance", action="store_true",
                        help="write console/pin-distance.json: how far each pin is behind, and when")
    args = parser.parse_args()
    if args.write_distance:
        return write_distance()
    if args.check_distance:
        return check_distance()
    if args.check:
        return check()
    manifest = build()
    write_hold_record()
    total = sum(item["bytes"] for entry in manifest.values() for item in entry["files"])
    print("copied %d files (%.1f MB) from %s"
          % (sum(len(e["files"]) for e in manifest.values()), total / 1e6,
             ", ".join("%s@%s" % (t, v["commit"]) for t, v in sorted(manifest.items()))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
