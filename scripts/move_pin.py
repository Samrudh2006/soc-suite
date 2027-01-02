#!/usr/bin/env python3
"""Move a pin and run everything a pin move touches, in the order it has to happen.

A pin move is four generators and four checks, and doing them by memory has already cost two
red runs tonight: a moved pin left the hub table's pin cell and the built report stating the
old commit, and `check_all` stops at the first failing check while `check_live` cannot pass
before a deploy, so a local run reported that one and never reached the report check.

    python3 scripts/move_pin.py loghawk 22afe21                 # figures pin only
    python3 scripts/move_pin.py loghawk 22afe21 --console       # figures pin and console pin
    python3 scripts/move_pin.py loghawk 22afe21 --console --sha ae2b6493...

The console pin is refused when the engine bytes at the new commit differ from the copy the
console was driven against. That is the rule this script exists for: a pin is a pointer and the
hash is the evidence, so a moved pin over changed bytes publishes an old engine's results beside
a new commit. Pass --sha with the hash you drove against to move it after a drive; pass
--expect-changed when the bytes are meant to differ and the drive is still owed, and the script
will say so and leave the console pin alone.
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import json
import re
import os
import subprocess
import sys
import time

try:                                     # run as a script, or imported as a module
    import atomic_io
except ImportError:                      # imported from the repository root
    import sys as _sys, os as _os
    _sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
    import atomic_io

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIGURES = os.path.join(ROOT, "figures.json")
MANIFEST = os.path.join(ROOT, "console", "engines", "manifest.json")
PROVEN = os.path.join(ROOT, "console", "PROVEN.json")
BUILD_CONSOLE = os.path.join(ROOT, "scripts", "build_console.py")


def run(*command: str) -> None:
    result = subprocess.run(list(command), cwd=ROOT, capture_output=True, text=True)
    if result.returncode != 0:
        sys.stderr.write(result.stdout + result.stderr)
        raise SystemExit("%s failed" % " ".join(command))


def show(*command: str) -> str:
    result = subprocess.run(list(command), cwd=ROOT, capture_output=True, text=True)
    if result.returncode != 0:
        sys.stderr.write(result.stdout + result.stderr)
        raise SystemExit("%s failed" % " ".join(command))
    return result.stdout


NUMBER = re.compile(r"[0-9][0-9,]*(?:\.[0-9]+)?")


def numbers(text: str) -> set:
    return {match.replace(",", "") for match in NUMBER.findall(text or "")}


def carries(value, text) -> bool:
    """Whether a file states the numbers in a published value.

    Matched on the numbers, not the phrasing: the value is a label a reader sees and the file
    states the same figures in its own words. A missing number is what a re-measurement looks
    like from here, and that is the case this has to catch.
    """
    if text is None:
        return False
    present = numbers(text)
    return all(token in present for token in numbers(str(value)))


def file_at(repo: str, commit: str, path: str):
    result = subprocess.run(["git", "-C", repo, "show", "%s:%s" % (commit, path)],
                            capture_output=True)
    return result.stdout.decode("utf-8", "replace") if result.returncode == 0 else None


def resource_figures(spec: dict, commit: str, repos: str):
    """Point every figure's citation at a commit, where that commit's copy still states it.

    Returns (moved, left behind). A figure whose file no longer states the value is left on
    its old citation and named: that is a re-measurement, and re-citing it at a commit that
    does not state the number would turn a true citation into a false one.
    """
    moved, left = 0, []
    for entry in spec.get("jsonld", []):
        for source in entry.get("sources", []):
            if source.get("commit") == commit:
                continue
            local = os.path.join(repos, source["repo"].split("/")[-1])
            if carries(entry["value"], file_at(local, commit, source["path"])):
                source["commit"] = commit
                moved += 1
            else:
                left.append("%s (%s no longer states it)" % (entry["name"], source["path"]))
    return moved, left


DRY_RUN = False
# Overridable so a test can hold its own journal instead of deleting the one a real move
# is using - a test that removes state it did not create wiped a live move's journal once.
JOURNAL = os.environ.get("MOVE_PIN_JOURNAL") or os.path.join(
    ROOT, "console", ".pin-move-in-progress.json")


def _write(path: str, text: str) -> None:
    """Write a record, unless this is a dry run - a dry run writes nothing at all."""
    if DRY_RUN:
        return
    atomic_io.write_text(path, text)


def index_problems(root: str, paths: list) -> list:
    """Paths whose staged blob is not the working file's bytes.

    move_pin stages what it generated, and a staged file is not a checked file. This box
    has produced a NUL blob of exactly the right size at a sandbox pause: the index holds
    it, git status shows the path as staged, check_staged sees a blob different from HEAD
    and passes, and the commit carries NULs where a page should be. Four files went into
    the index that way on 2026-12-30 and push.sh caught them, not this script - so the
    writer now makes the comparison push.sh makes: the index blob against
    `git hash-object` of the working file.
    """
    problems = []
    for path in paths:
        full = os.path.join(root, path)
        if not os.path.isfile(full):
            continue
        staged = subprocess.run(["git", "-C", root, "rev-parse", ":" + path],
                                capture_output=True, text=True)
        working = subprocess.run(["git", "-C", root, "hash-object", full],
                                 capture_output=True, text=True)
        staged_hash = staged.stdout.strip() if staged.returncode == 0 else "no blob"
        if staged_hash != working.stdout.strip():
            problems.append("  %s: index has %s, working tree has %s"
                            % (path, staged_hash, working.stdout.strip()))
    return problems


def _pins() -> dict:
    """The engine table build_console.py generates the manifest from."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("_build_console_pins", BUILD_CONSOLE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return getattr(module, "PINS", {})


def bundle_sha(repo: str, commit: str, sources: list) -> str:
    """The engine's bytes at a commit, as one hash.

    One file is that file's sha256, so a single-bundle engine reads exactly as before.
    An engine made of many files is a hash over all of them, path by path, because a
    single-file proxy is blind to every file after the first: phishscope's __init__.py
    did not change at 66a7643 while its scoring.py did, and a check on files[0] alone
    would have called that "bytes unchanged" and moved the pin over an engine nobody
    had driven.
    """
    if len(sources) == 1:
        blob = subprocess.run(["git", "-C", repo, "show", "%s:%s" % (commit, sources[0])],
                              capture_output=True)
        if blob.returncode != 0:
            raise SystemExit("%s does not carry %s at %s" % (repo, sources[0], commit))
        return hashlib.sha256(blob.stdout).hexdigest()
    combined = hashlib.sha256()
    for path in sorted(sources):
        blob = subprocess.run(["git", "-C", repo, "show", "%s:%s" % (commit, path)],
                              capture_output=True)
        if blob.returncode != 0:
            raise SystemExit("%s does not carry %s at %s" % (repo, path, commit))
        combined.update(("%s %s\n" % (path, hashlib.sha256(blob.stdout).hexdigest())).encode())
    return combined.hexdigest()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("tool")
    ap.add_argument("commit")
    ap.add_argument("--console", action="store_true",
                    help="move the console engine pin as well as the figures pin")
    ap.add_argument("--sha", default="", help="the bundle hash the console was driven against")
    ap.add_argument("--expect-changed", action="store_true",
                    help="the engine bytes moved and the drive is still owed")
    ap.add_argument("--repos", default=os.path.dirname(ROOT), help="where the clones are")
    ap.add_argument("--dry-run", action="store_true",
                    help="decide and report, write nothing and run no generator")
    args = ap.parse_args(argv)
    global DRY_RUN
    DRY_RUN = args.dry_run


    figures = json.load(open(FIGURES, encoding="utf-8"))
    spec = figures["tools"].get(args.tool)
    if spec is None:
        raise SystemExit("no tool %r in figures.json" % args.tool)

    # A move writes four records that must agree. An interrupted one leaves some moved and
    # others not - three times on 2026-12-30 - and the next reader cannot tell which. The
    # journal names the unfinished move, and the next run refuses until it is finished or
    # the journal is removed deliberately.
    if os.path.exists(JOURNAL) and not args.dry_run:
        try:
            with open(JOURNAL, encoding="utf-8") as handle:
                pending = json.load(handle)
        except (OSError, ValueError):
            pending = {}
        # This move's own children (generators, the test suite) run while its journal exists,
        # so a journal this process tree wrote is not an unfinished move - it is this one.
        if str(pending.get("pid")) != os.environ.get("MOVE_PIN_JOURNAL_PID"):
            raise SystemExit(
                "move_pin: an earlier move did not finish (%s -> %s, started %s). Finish it "
                "before starting another:\n  python3 scripts/move_pin.py %s %s%s%s"
                % (pending.get("tool", "?"), str(pending.get("commit", "?"))[:8],
                   pending.get("started", "?"), pending.get("tool", "<tool>"),
                   pending.get("commit", "<commit>"),
                   " --console" if pending.get("console") else "",
                   (" --sha " + pending["sha"]) if pending.get("sha") else ""))


    repo = os.path.join(args.repos, spec["source"]["repo"].split("/")[-1])
    if not os.path.isdir(repo):
        raise SystemExit("no clone of %s at %s" % (spec["source"]["repo"], repo))
    run("git", "-C", repo, "cat-file", "-e", "%s^{commit}" % args.commit)

    console_note = ""
    if args.console:
        manifest = json.load(open(MANIFEST, encoding="utf-8"))
        entry = manifest.get(args.tool) or {}
        # The file list comes from the table that generates the manifest, not from the manifest.
        # The manifest is written *from* that table, so reading it back makes a layout change
        # unpinnable: the new commit is asked for the old file list, the old commit for the new
        # one, and both raise "does not carry" - a could-not-look reported as a red.
        table = _pins()
        if args.tool in table:
            _directory, table_commit, sources = table[args.tool]
            old_pin = table_commit
        else:
            sources = [f.get("source") for f in (entry.get("files") or []) if f.get("source")]
            # Capture the pin before anything is written: `entry` is a reference into `manifest`,
            # so reading it after the write returns the new commit and the pin table never matches.
            old_pin = entry.get("commit") or ""
        if not sources:
            raise SystemExit("%s has no engine copy in the manifest" % args.tool)
        # Both sides of the comparison are the same shape: the bytes at the pinned commit and the
        # bytes at the commit being pinned, over every file the console copies.
        def carried(commit, paths):
            """The paths a commit actually holds. A layout change means the new list names files
            the old commit never had, and hashing the new list at the old commit raises "does not
            carry" - a could-not-look reported as a red, which makes a layout change unpinnable."""
            keep = []
            for path in paths:
                if subprocess.run(["git", "-C", repo, "cat-file", "-e", "%s:%s" % (commit, path)],
                                  capture_output=True).returncode == 0:
                    keep.append(path)
            return keep

        old_sources = carried(old_pin, sources) if old_pin else []
        added = [path for path in sources if path not in old_sources]
        was = bundle_sha(repo, old_pin, old_sources) if old_sources else ""
        now = bundle_sha(repo, args.commit, sources)
        if args.sha and now != args.sha:
            raise SystemExit("the bundle at %s is %s, not the %s you drove against"
                             % (args.commit, now, args.sha))
        if now != was:
            if not args.sha and not args.expect_changed:
                raise SystemExit(
                    "the engine bundle changed (%s -> %s). Drive the console, then pass --sha %s"
                    % (was[:12], now[:12], now))
            if args.expect_changed and not args.sha:
                console_note = ("engine bytes moved (%s -> %s); the console pin is NOT moved, "
                                "a drive is owed" % (was[:12], now[:12]))
            if added:
                console_note += ("; the engine's file set changed, %d file(s) new to the copy: %s"
                                 % (len(added), ", ".join(added)))
            else:
                manifest[args.tool]["commit"] = args.commit
                _write(MANIFEST, json.dumps(manifest, indent=2, sort_keys=True) + "\n")
                proven = json.load(open(PROVEN, encoding="utf-8"))
                if args.tool in proven.get("consoles", {}):
                    proven["consoles"][args.tool]["commit"] = args.commit
                    _write(PROVEN, json.dumps(proven, indent=1, ensure_ascii=False) + "\n")
                text = open(BUILD_CONSOLE, encoding="utf-8").read()
                if old_pin:
                    text = re.sub(r'("%s":\s*\(\s*"[^"]+",\s*")%s(")'
                                  % (args.tool, old_pin),
                                  r'\g<1>%s\g<2>' % args.commit, text)
                _write(BUILD_CONSOLE, text)
                console_note = "console pin moved to %s over the bytes driven (%s)" % (
                    args.commit, now[:12])
        else:
            # Bytes unchanged, so the recorded drive still describes the engine and the pin can
            # move. It has to move in all three places the console pin lives - the manifest, the
            # proven record, and the pin table build_console.py regenerates the manifest from.
            # Writing only the manifest looked like a move and was undone by the next build.
            manifest[args.tool]["commit"] = args.commit
            _write(MANIFEST, json.dumps(manifest, indent=2, sort_keys=True) + "\n")
            proven = json.load(open(PROVEN, encoding="utf-8"))
            if args.tool in proven.get("consoles", {}):
                proven["consoles"][args.tool]["commit"] = args.commit
                _write(PROVEN, json.dumps(proven, indent=1, ensure_ascii=False) + "\n")
            text = open(BUILD_CONSOLE, encoding="utf-8").read()
            if old_pin:
                text = re.sub(r'("%s":\s*\(\s*"[^"]+",\s*")%s(")'
                              % (args.tool, old_pin),
                              r'\g<1>%s\g<2>' % args.commit, text)
            _write(BUILD_CONSOLE, text)
            console_note = ("engine bytes unchanged (%s), so the drive still describes this "
                            "engine; console pin moved to %s" % (now[:12], args.commit))

    # check_pins reads the sources figures.json declares. A README row names its own source -
    # "loghawk:docs/SCALE.md" - which is a claim about loghawk at the pinned sha, and no part of
    # this pre-flight looked at it: on 2027-01-02 loghawk's throughput row moved past a pin that
    # changed the number it states, and the landing gate caught it one commit later. The rows are
    # read here, at the commit about to be pinned, before anything is written.
    rows = subprocess.run(
        [sys.executable, os.path.join(ROOT, "scripts", "check_readme_row_numbers.py"),
         "--pin", "%s=%s" % (args.tool, args.commit)],
        cwd=ROOT, capture_output=True, text=True)
    if rows.returncode != 0:
        said = [line for line in ((rows.stdout or "") + (rows.stderr or "")).splitlines()
                if line.strip()][-8:]
        raise SystemExit("the pin move would leave a README row stating a number its own source "
                         "does not carry at %s, so it is refused:\n  %s"
                         % (args.commit[:8], "\n  ".join(said)))
    if args.dry_run:
        print("dry run: the figures pin would move to %s%s"
              % (args.commit, ("; " + console_note) if console_note else ""))
        return 0
    # A move changes the pin; the figures keep citing the commit they were read at unless the
    # move carries them too. Nine tools reached 2026-12-30 with every figure cited behind its
    # pin and nothing noticed, because the values were still true: a reader saw "pinned X"
    # beside numbers X was never checked against. So the move re-sources each citation to the
    # new commit, and only where that commit's copy of the file still carries the value. A
    # figure whose file moved is left where it is and named, because that is a re-measurement
    # and the number needs a reader's eye, not a new citation.
    resourced, left_behind = resource_figures(spec, args.commit, args.repos)
    # A move stages files and writes records in a clone other lanes also fetch in. Two git
    # writers in one clone is how a reader sees "is not a GIT packfile" or an inflate error and
    # then succeeds on retry - which teaches everyone to ignore a git error that will one day be
    # a damaged clone. So a real move runs under the box's gate lock, where git writes are
    # serialised. A dry run writes nothing and needs no lock; a machine without the lock (CI)
    # has one lane and proceeds.
    LOCK = "/workspace/gate_lock.py"
    if not DRY_RUN and os.path.exists(LOCK) and not os.environ.get("GATE_LOCK_HELD"):
        raise SystemExit(
            "move_pin: a real move stages files and writes records, so it runs under the gate "
            "lock to keep one git writer in this clone at a time:\n"
            "  python3 /workspace/gate_lock.py run --label \"pin move %s\" -- "
            "python3 scripts/move_pin.py %s" % (args.tool, " ".join(argv or [])))

    if not DRY_RUN:
        os.environ["MOVE_PIN_JOURNAL_PID"] = str(os.getpid())
        _write(JOURNAL, json.dumps({"tool": args.tool, "commit": args.commit,
                                    "console": bool(args.console), "sha": args.sha,
                                    "pid": os.getpid(),
                                    "started": time.strftime("%Y-%m-%dT%H:%M:%S")},
                                   indent=1) + "\n")
    spec["source"]["commit"] = args.commit
    # Before the pin is written: if it would strand a figure, nothing is written at all.
    # re-read the pinned copies and refuse if a quoted figure is no longer stated there. Everything
    # below regenerates the pages from figures.json and then checks them against figures.json, so a
    # figure that has not changed passes all of it while the copy it was quoted from moved
    # underneath: five rows drifted exactly that way (beaconhunter, chainfish, ioctrace, kavacham,
    # loghawk), and the only thing that noticed was check_pins.py in the hourly sweep, one landing
    # later. check_pins.py stays the sweep for a pin moved by hand; this is the pre-flight for a pin
    # moved by this script, and neither owns the other's job.
    sys.path.insert(0, os.path.join(ROOT, "scripts"))
    import check_pins
    moved = json.loads(json.dumps(spec))
    moved.setdefault("source", {})["commit"] = args.commit
    verdict = check_pins.inspect(args.tool, moved, args.repos, False)
    # `stale` is the file the figure is quoted from no longer stating it at the new pin;
    # `moved-values` is the same thing where the file is JSON and a value moved. Both mean the row
    # would publish a number the pinned copy does not carry. `cannot-look` is not a refusal here:
    # this guard's instrument is the clone, and a missing clone is the sweep's problem, not a fault.
    if verdict.get("state") in ("stale", "moved-values"):
        raise SystemExit("the pin move would strand a figure, so it is refused: %s. Re-derive the "
                         "figure from its own record at the new commit, or hold the pin."
                         % verdict.get("why", verdict.get("state")))
    _write(FIGURES, json.dumps(figures, indent=1, ensure_ascii=False) + "\n")


    # Every generator, enumerated rather than listed, in the order they depend on. A pin move that
    # skipped one left coverage.html stale and docs.html describing the state before coverage was
    # rebuilt, and the checks caught it after the move had been written. A generator nobody has
    # classified here is a failure rather than something to remember: the order cannot live in
    # someone's head, because the next generator added will not be in it.
    # Writers only: build_readme_assets.py verifies the charts rather than writing them, and
    # exits 2 when run without --check. Every build_*.py is checked below whether or not it
    # writes, so a new generator that is missing from this list fails its own check on the next
    # move instead of being forgotten.
    order = ["build_console.py", "build_reports.py", "build_coverage.py", "build_docs.py"]
    present = sorted(os.path.basename(p) for p in
                     glob.glob(os.path.join(ROOT, "scripts", "build_*.py")))
    missing = [p for p in order if p not in present]
    if missing:
        raise SystemExit("the pin-move order names generators this repository does not have: %s"
                         % ", ".join(missing))
    # A generator that refuses to run without an explicit mode gets one here. build_proofs.py
    # writes docs/figure-proofs.json and the pin cells only under --write, so a move that reached
    # it in the check pass alone failed on every run: the write pass never wrote it.
    # build_proofs is deliberately NOT here. Its cells are dated from the commit that introduced
    # each tool's block, and mid-landing that commit does not exist yet: writing them here dates
    # every cell to the previous measurement and the next reader recomputes a different answer.
    # The order is two landings - this one moves the pin, the next one dates the cells - and
    # build_proofs refuses to write while figures.json is uncommitted rather than guessing.
    run(sys.executable, "scripts/sync_figures.py", "--write")
    for generator in order:
        if generator in present:
            run(sys.executable, os.path.join("scripts", generator))
    run(sys.executable, "scripts/sync_figures.py", "--check", "--verify-repos", args.repos)
    for generator in present:
        if generator == "build_proofs.py":
            continue      # dated in the landing after this one; see the note above
        run(sys.executable, os.path.join("scripts", generator), "--check")
    run(sys.executable, "scripts/check_page.py")
    run(sys.executable, "scripts/check_image_claims.py")
    run(sys.executable, "-m", "pytest", "tests/", "-q")

    # The two fixes for the stat-cache trap, applied where the trap bites: touch every file
    # the generators changed, stage them, then prove the index holds a different blob from
    # HEAD for each. A restored file with an old mtime is otherwise skipped by git add and
    # reported clean while the working tree holds the edit.
    changed = []
    for line in show("git", "status", "--porcelain").splitlines():
        path = line[3:].strip()
        if path and " -> " in path:
            path = path.split(" -> ")[-1]
        if path and path != "console/.pin-move-in-progress.json":
            changed.append(path)
    if changed:
        # Staging a file the generators just wrote is a race this box loses often: the index
        # keeps the pre-generation blob when stat info does not move, and a second writer in
        # the same clone can rewrite a generated file between the add and the check. So refresh
        # the stat cache, add, and look; add again if the index still disagrees, a bounded
        # number of times, because the failure this guards against is silent and the retry is
        # cheap. Only a mismatch that survives every attempt is a refusal.
        problems = []
        for _attempt in range(3):
            for path in changed:
                os.utime(os.path.join(ROOT, path), None)
            # --really-refresh exits 1 when the index "needs update", which is the signal that
            # it did its job, not a failure. Its effect is wanted, its status is not.
            subprocess.run(["git", "-C", ROOT, "update-index", "--really-refresh", "-q"],
                           capture_output=True, text=True)
            run("git", "add", *changed)
            problems = index_problems(ROOT, changed)
            if not problems:
                break
            time.sleep(0.3)
        run(sys.executable, "scripts/check_staged.py", "--intends", *changed)
        if problems:
            raise SystemExit(
                "move_pin: the index does not hold the working tree's bytes for:\n"
                + "\n".join(problems)
                + "\n  A NUL blob of the right size passes every size check and every staging "
                  "check; this is the comparison that sees it. The files were re-staged three "
                  "times, so something else is writing them - check for a second process in "
                  "this clone before running the move again.")

    if not DRY_RUN and os.path.exists(JOURNAL):
        os.unlink(JOURNAL)
    print("pin moved: %s -> %s" % (args.tool, args.commit))
    if resourced:
        print("figures re-sourced to %s: %d citation(s)" % (args.commit[:8], resourced))
    for line in left_behind:
        print("LEFT BEHIND %s: the pinned copy of that file no longer states it; re-measure or "
              "re-cite it by hand" % line)
    if console_note:
        print(console_note)
    print("generated and checked: hub table and JSON-LD, console page, reports, docs, tests")
    print("still to do by hand: commit, push, and read the run back; re-confirm any image the "
          "image-claims check names rather than recomputing its digest")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
