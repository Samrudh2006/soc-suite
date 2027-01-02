#!/usr/bin/env python3
"""One command that runs every guard this repository actually has.

Enumerated, not listed: any scripts/check_*.py is run, any scripts/render_*.py
that knows a --check mode is run in it, and the test suite is run. A guard added
tomorrow is picked up without touching this file.

    python3 scripts/check_all.py            # run everything, exit non-zero on drift
    python3 scripts/check_all.py --self-test  # prove each guard fails on a broken number

The self-test matters more than the run: a guard that cannot fail is a script
that prints OK. It copies the page, breaks a number in the copy, and requires the
guard to reject it.
"""

from __future__ import annotations

import argparse
import bisect
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG = os.path.join(ROOT, "scripts", "check_all.json")
GUARD_DIRS = [d for d in ("scripts", "bench", "tools") if os.path.isdir(os.path.join(ROOT, d))]


def _python_files(pattern: str) -> list:
    found = []
    for folder in GUARD_DIRS:
        found += glob.glob(os.path.join(ROOT, folder, pattern))
    return sorted(found)


def _run(path: str, *extra: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, path] + list(extra), cwd=ROOT,
                          capture_output=True, text=True)


def _supports(path: str, flag: str) -> bool:
    try:
        with open(path, encoding="utf-8") as fh:
            return flag in fh.read()
    except OSError:
        return False


def _counted(line: str):
    """The largest count-with-a-unit on a success line, or None.

    A digit is not evidence: a page's byte count or a file size is a number the gate did not
    examine. The unit is what makes it a count of work - "18 fixtures", "23 figures", "4,562
    strings", "8 pages scanned", "16 of 16 tools looked at".
    """
    pairs = re.findall(r"\b(\d[\d,]*)\s+(?:of\s+\d[\d,]*\s+)?([A-Za-z][A-Za-z-]*)", line)
    return max(int(number.replace(",", "")) for number, _unit in pairs) if pairs else None


def _count_state(line: str) -> str:
    """silent, count-without-unit, count-of-zero, or counted - the three debt states and a pass."""
    if not line.strip():
        return "silent"
    counted = _counted(line)
    if counted is None:
        return "count-without-unit"
    return "counted" if counted > 0 else "count-of-zero"


def _debt() -> dict:
    """The gates that still pass without saying what they examined, and the ceiling on them."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "uncounted-debt.json")
    if not os.path.exists(path):
        return {"ceiling": 0, "gates": []}
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def guards() -> list:
    """Every check script, plus every builder that can verify without writing.

    Named for what they check rather than what they build: on 2026-12-28 this
    enumerated check_*.py and render_*.py only, while CI also ran
    `build_console.py --check`, `build_docs.py --check`, `build_coverage.py
    --check`, `build_readme_assets.py --check`, `build_reports.py --check` and
    `sync_figures.py --check`. Six checks that CI ran were invisible here, and
    "all guards pass" was true and narrower than it looked. scripts/check_ci_parity.py
    now fails when that happens again, so the fix is not this list getting longer
    by hand - it is that the list can no longer quietly fall behind.
    """
    found = [(p, []) for p in _python_files("check_*.py") if not p.endswith("check_all.py")]
    for pattern in ("render_*.py", "build_*.py"):
        for path in _python_files(pattern):
            if _supports(path, "--check"):
                found.append((path, ["--check"]))
    for path in _python_files("sync_figures.py"):
        if _supports(path, "--check"):
            found.append((path, ["--check"]))
    # A guard with a strict mode its own runner does not use has that strictness only for
    # whoever remembers the flag. check_svg_claims had one - unowned numbers were notes unless
    # --strict-unowned was passed, and this runner did not pass it - so a chart could draw a
    # number no record owns and the gate stayed green. The flag is the gate's now.
    # sync_figures.py's own runner used --check while the publish gate also ran --check-states,
    # and that difference was invisible: on 2026-12-31 a row cited a commit whose record no
    # longer stated its value, the local gate said "0 failed", and the publish gate went red and
    # froze the hub. The strict flag is the gate's now, so the two run the same thing.
    strict = {"check_svg_claims.py": ["--strict-unowned"],
              "sync_figures.py": ["--check", "--check-states"]}
    return [(path, strict.get(os.path.basename(path), args)) for path, args in found]


def _floor() -> int:
    """The number of broken figures the self-test must reject in this repository.

    Written down rather than assumed: a guard that narrows quietly would otherwise
    keep printing a ratio nobody reads. Widening a guard is rewarded, narrowing it
    turns the self-test red.
    """
    # A config that cannot be read is not a floor of 1. Measured 2026-12-31: a malformed
    # check_all.json was swallowed here and in check_guards_fail.py, and both floors fell from
    # their written values (5 and 22) to 1 without a word - a threshold that narrows itself in
    # silence is the fault this file exists to catch, one layer up. So the two cases are named
    # and refused, exit 3, which is "cannot decide".
    try:
        with open(CONFIG, encoding="utf-8") as fh:
            return int(json.load(fh).get("self_test_floor", 1))
    except OSError as exc:
        print("REFUSED: %s cannot be read (%s), so the self-test floor is unknown and this run "
              "cannot say whether the guards are passing or failing."
              % (CONFIG, getattr(exc, "strerror", None) or exc), file=sys.stderr)
        raise SystemExit(3)
    except ValueError as exc:
        print("REFUSED: %s is not valid JSON (%s), so the self-test floor is unknown; defaulting "
              "to 1 would quietly weaken the floor the file exists to state."
              % (CONFIG, exc), file=sys.stderr)
        raise SystemExit(3)


def _tree_state() -> str:
    try:
        return subprocess.run(["git", "status", "--porcelain"], cwd=ROOT,
                              capture_output=True, text=True).stdout
    except OSError:
        return ""


# A guard that cannot run in the build has to say so, by name and with the route it runs by
# instead. Without this the profile is a list of what someone remembered to wire: 25 guards
# here, 14 reached by a push, and "all guards pass" true and narrower than it looked - the same
# fault the enumeration comment above records, one layer up.
#
# An entry is (why it cannot run in the build, the route it runs by instead). An entry naming a
# guard that does not exist fails the run: an exclusion that outlives its guard is a claim about
# coverage nobody is checking.
CI_EXCLUSIONS = {
    "tools/check_served_files.py": (
        "fetches every file the page asks for at load from the deployed site, and a build has no "
        "deploy to read; it also cannot decide from a repository alone, which is the whole point "
        "of it",
        "pages.yml, live job after deploy-pages, and by hand against a local server with --base"),
    "scripts/check_live.py": (
        "needs the deployed site, which does not exist until after this build deploys",
        "pages.yml, live job: sync_figures --check --verify-live, after deploy-pages"),
    "scripts/check_build_stamp.py": (
        "fetches each site's build.json over the network; a build has no deploy to read",
        "the sweep, hourly, against the live hub"),
    "scripts/check_pairs.py": (
        "reads each sibling clone's last landing, and the ci profile checks out one repository; in "
        "a runner with no clones it can only say cannot-decide, which is correct and useless there",
        "the sweep, hourly, where the sixteen clones are: check_all in /tmp/soc-suite"),
    "scripts/check_pins.py": (
        "compares each tool repository's head with the pin, and the build checks out one repository",
        "figures.yml, which clones the three tool repositories"),
    "scripts/check_quotable.py": (
        "reads each cited results.json at a pinned commit from a tool repository's clone",
        "figures.yml, which clones the three tool repositories"),
    "scripts/check_hub_rebuild.py": (
        "rebuilds the hub from figures.json and needs a clone of every tool to write each figure's "
        "note; the build checks out three, so it would write gap sentences and compare a page that "
        "differs for a reason that is not the page's fault",
        "the sweep, hourly, where all sixteen clones are: check_all in /tmp/soc-suite"),
    "scripts/build_proofs.py": (
        "derives each pin cell's date from the commit that last changed that tool's block, which a "
        "shallow checkout does not contain; it refuses a shallow clone with exit 3 rather than "
        "dating every cell from the one commit it can see",
        "the sweep, hourly, in a full clone: check_all in /tmp/soc-suite"),
    "scripts/check_staged.py": (
        "reads the git index for staged changes; a fresh checkout has none, so it would pass "
        "without testing anything",
        "push.sh, before every commit"),
    "scripts/check_mode_churn.py": (
        "compares the index against HEAD, and a fresh checkout has nothing staged; run there it "
        "would compare an empty index and pass without testing anything",
        "push.sh, before every commit"),
}


def ci_excluded(found: list) -> tuple:
    """Which guards this profile skips, and whether an exclusion names a guard that is gone."""
    names = {os.path.relpath(path, ROOT) for path, _ in found}
    skipped = {name: CI_EXCLUSIONS[name] for name in CI_EXCLUSIONS if name in names}
    stale = sorted(name for name in CI_EXCLUSIONS if name not in names)
    return skipped, stale


def _write_names(path: str, names: list) -> None:
    """Write guard names, one per line, for a caller that must not parse this run's prose.

    A name recovered by splitting a sentence is a name that will one day be the wrong word: on
    2027-01-01 a gate took "the test suite" for "the" and deferred a failing suite. A sweep that
    writes its own names removes the parse, and the file is deleted by the caller before the run
    so a stale list cannot excuse a guard this run never excused.
    """
    if not path:
        return
    with open(path, "w", encoding="utf-8") as handle:
        for name in names:
            handle.write("%s\n" % name)


def run_all(verbose: bool = True, profile: str = "", failed_file: str = "",
            undecided_file: str = "") -> int:
    failures = 0
    # Aggregates inherit the codes they aggregate: 1 when something failed, 3 when nothing failed
    # but something could not be decided, 0 only when every check decided and agreed. The three
    # counts are printed so a reader sees "cannot decide: the deploy is 40 seconds behind" rather
    # than FAIL (fleet standard, 2026-12-31).
    undecided = []
    uncounted = []
    debt_seen = []
    cleared = []
    failed_names = []
    debt = _debt()
    before = _tree_state()
    found = guards()
    skipped = {}
    if profile == "ci":
        skipped, stale = ci_excluded(found)
        for name in stale:
            print("EXCLUSION %s is excluded from the ci profile and no longer exists: delete the "
                  "entry or restore the guard" % name, file=sys.stderr)
            failures += 1
        for name, (why, route) in sorted(skipped.items()):
            print("excluded %s  %s; runs in %s" % (name, why, route))
    for path, extra in found:
        name = os.path.relpath(path, ROOT)
        if name in skipped:
            continue
        result = _run(path, *extra)
        if result.returncode != 0 and "the following arguments are required" in result.stderr:
            # a guard that needs a fixture or a run directory cannot be called
            # blind; say so instead of pretending it passed or failed
            print("skip %s  needs arguments of its own" % name)
            undecided.append((name, "needs arguments of its own"))
            continue
        if result.returncode == 3:
            # Not a failure: the guard could not ask its question. Flattening 3 into 1 is how a
            # gate goes red for a known reason on every push, and a gate that is red for a known
            # reason teaches people to ignore red.
            tail = (result.stdout + result.stderr).strip().splitlines()
            undecided.append((name, tail[-1] if tail else "exit 3"))
            print("cannot decide %s  %s" % (name, tail[-1] if tail else "exit 3"))
            continue
        if result.returncode != 0:
            failures += 1
            failed_names.append(name)
            print("FAIL %s" % name, file=sys.stderr)
            for line in (result.stdout + result.stderr).strip().splitlines()[-6:]:
                print("     " + line, file=sys.stderr)
        else:
            # The last NON-EMPTY line of stdout: three gates in the fleet end with a blank line,
            # so a rule keyed on the last line would pass or fail on a trailing newline.
            tail = [line for line in (result.stdout or "").splitlines() if line.strip()]
            if not tail:
                tail = [line for line in (result.stderr or "").splitlines() if line.strip()]
            last = tail[-1] if tail else ""
            # A gate that says ok because it examined nothing is the same fault as one that says
            # no because it could not look. The success line has to carry the count it examined,
            # and zero is the exact failure. The count is read off the line, never assumed.
            state = _count_state(last)
            if state != "counted":
                entry = next((item for item in debt["gates"] if item["name"] == name), None)
                if entry is None:
                    uncounted.append((name, "%s: %s" % (state, last or "no output on success")))
                    print("NOCOUNT %s  %s: %s" % (name, state, last or "no output on success"))
                else:
                    debt_seen.append((name, state, entry.get("prints", ""), entry.get("will_print", "")))
            else:
                if any(item["name"] == name for item in debt["gates"]):
                    cleared.append((name, last))
                elif verbose:
                    print("ok   %s%s" % (name, "  " + last))
    # Which runner, and how many tests it collected, is printed whether the suite
    # passes or not. unittest and pytest do not collect the same set: a module that
    # imports pytest is invisible to unittest, so a smaller suite can look like a
    # pass. The count next to the runner name is what makes that visible.
    has_pytest = subprocess.run([sys.executable, "-c", "import pytest"],
                                capture_output=True).returncode == 0
    if has_pytest:
        runner = "pytest"
        tests = subprocess.run([sys.executable, "-m", "pytest", "tests", "-q"],
                               cwd=ROOT, capture_output=True, text=True)
        output = (tests.stdout or "") + (tests.stderr or "")
        count = re.search(r"(\d+) passed", output)
        collected = count.group(1) if count else "?"
        summary = "%s tests (%s)" % (collected, runner)
    else:
        runner = "unittest"
        tests = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-q"],
                               cwd=ROOT, capture_output=True, text=True)
        output = (tests.stderr or "") + (tests.stdout or "")
        count = re.search(r"Ran (\d+) test", output)
        collected = count.group(1) if count else "?"
        summary = "%s tests (%s, pytest not installed - a module that imports it is not collected)" % (
            collected, runner)
    if tests.returncode != 0:
        failures += 1
        failed_names.append("the test suite")
        print("FAIL the test suite  " + summary, file=sys.stderr)
        for line in output.strip().splitlines()[-8:]:
            print("     " + line, file=sys.stderr)
    else:
        print("ok   the test suite  " + summary)
    after = _tree_state()
    if after != before:
        changed = sorted({line[3:] for line in after.splitlines()} -
                         {line[3:] for line in before.splitlines()})
        print("\nnote: running the guards rewrote %d file(s): %s"
              % (len(changed), ", ".join(changed[:5])), file=sys.stderr)
    ran = len(found) - len(skipped)
    # A red gate never prints a success line, so a sweep that read it as silent would put a real
    # gate into debt and send a lane to fix something that is not broken. The list is judged only
    # on a green tree; on a red one the honest answer is that the success lines could not be read.
    if failures:
        print("cannot judge the success lines while %d gate(s) fail: the %d entr(ies) in "
              "scripts/uncounted-debt.json were not re-read this run" % (failures, len(debt["gates"])))
        debt_seen, cleared = [], []
    for name, state, prints, will_print in debt_seen:
        print("debt %s  [%s] prints: %s  will print: %s" % (name, state, prints, will_print))
    for name, last in cleared:
        print("debt cleared %s  now prints: %s - remove it from scripts/uncounted-debt.json"
              % (name, last))
    if len(debt["gates"]) > int(debt.get("ceiling", 0)):
        print("FAIL the uncounted-gate debt list grew to %d entries, past its ceiling of %d: fix a "
              "gate or raise the ceiling deliberately, never by adding a name"
              % (len(debt["gates"]), int(debt.get("ceiling", 0))), file=sys.stderr)
        failures += 1
        failed_names.append("the uncounted-gate debt list")
    elif debt["gates"]:
        print("debt %d gate(s) still pass without a count of what they examined: %s"
              % (len(debt["gates"]), ", ".join(sorted(item["name"].split("/")[-1]
                                                       for item in debt["gates"]))))
    if uncounted:
        for name, line in uncounted:
            print("FAIL %s  its success line carries no count greater than zero: %s"
                  % (name, line), file=sys.stderr)
            failed_names.append(name)
        failures += len(uncounted)
    _write_names(failed_file, failed_names)
    _write_names(undecided_file, [name for name, _why in undecided])
    if failures:
        print("\n%d failed, %d could not be decided, %d ran"
              % (failures, len(undecided), ran), file=sys.stderr)
        for name, why in undecided:
            print("  cannot decide %s  %s" % (name, why), file=sys.stderr)
        return 1
    if undecided:
        print("\n0 failed, %d could not be decided, %d ran" % (len(undecided), ran))
        for name, why in undecided:
            print("  cannot decide %s  %s" % (name, why))
        return 3
    if skipped:
        print("\nall guards pass (%d run, %d excluded from this profile by name above)"
              % (ran, len(skipped)))
        return 0
    print("\nall guards pass")
    return 0


def _visible_text(page: str) -> str:
    """The page as a reader sees it: no scripts, no styles, no tags."""
    text = re.sub(r"<script\b.*?</script>", " ", page, flags=re.S | re.I)
    text = re.sub(r"<style\b.*?</style>", " ", text, flags=re.S | re.I)
    return re.sub(r"<[^>]+>", " ", text)


def _visible_numbers(page: str, limit: int = 8) -> list:
    text = _visible_text(page)
    seen, out = set(), []
    for match in re.finditer(r"(?<![\w.])(\d{1,4})(?![\w])", text):
        figure = match.group(1)
        if figure in seen:
            continue
        seen.add(figure)
        out.append(figure)
        if len(out) >= limit:
            break
    return out


def _hidden_spans(page: str) -> list:
    """Character ranges a reader never sees: script and style bodies."""
    spans = []
    for match in re.finditer(r"<(script|style)\b.*?</\1>", page, flags=re.S | re.I):
        spans.append((match.start(), match.end()))
    # A tag's own text is not what a reader sees either: an attribute holding the figure is a
    # second candidate that no guard reads, which is how a break landed on the wrong occurrence.
    for match in re.finditer(r"<[^>]+>", page):
        spans.append((match.start(), match.end()))
    return spans


def _break(page: str, figure: str) -> str:
    """Append a digit to the one place that figure is written where a reader can see it.

    The earlier version took the first ">" + figure in the whole file, which can sit inside a
    script or a JSON-LD block. The mutation then changed bytes the page never renders, the
    guard was asked to reject a page that reads exactly as before, and a "not caught" verdict
    was recorded against the guard rather than against the mutation.
    """
    hidden = sorted(_hidden_spans(page))
    starts = [start for start, _ in hidden]

    def seen_by_reader(at: int) -> bool:
        # bisect rather than a scan: this runs once per occurrence, and a linear scan over
        # every tag in the page made the self-test slow enough to stall the suite.
        i = bisect.bisect_right(starts, at) - 1
        return not (i >= 0 and hidden[i][0] <= at < hidden[i][1])

    candidates = [m.start() + 1 for m in re.finditer(r">" + re.escape(figure) + r"(?![\w])", page)
                  if seen_by_reader(m.start() + 1)]
    if len(candidates) != 1:
        candidates = [m.start() for m in re.finditer(r"(?<![\w.])%s(?![\w])" % re.escape(figure), page)
                      if seen_by_reader(m.start())]
    if len(candidates) != 1:
        return page
    at = candidates[0] + (1 if page.startswith(">" + figure, candidates[0]) else 0)
    insert = at + len(figure)
    return page[:insert] + "9" + page[insert:]


def self_test() -> int:
    """Prove the guards can fail: break a number, and require at least one to reject it.

    Two routes. A guard that takes --page is pointed at a broken copy. A repository
    whose guard reads the page at its own path is tested by breaking the real page
    for the length of one run and putting it back in a finally block.
    """
    page = os.path.join(ROOT, "docs", "index.html")
    if not os.path.exists(page):
        page = os.path.join(ROOT, "index.html")
    if not os.path.exists(page):
        print("no page to break", file=sys.stderr)
        return 1
    with open(page, encoding="utf-8") as fh:
        original = fh.read()
    figures = _visible_numbers(original, limit=40)
    if not figures:
        print("no number in the visible text to break", file=sys.stderr)
        return 1

    page_guards = [p for p, _ in guards() if _supports(p, "--page")]
    if page_guards:
        # A mutation is only a test if it targets the cell it claims to test. A figure that
        # appears more than once in the visible text cannot be targeted by value: the break
        # lands on whichever occurrence the markup reaches first, which may be a different
        # cell from the one the guard reads, and the guard can then reject something else and
        # report an acceptance it never earned. Those figures are counted and named as skipped
        # rather than silently mutated - the rule is ioctrace's, and it caught a false pass in
        # its own harness the same way.
        visible = _visible_text(original)
        unique, skipped = [], []
        for figure in figures:
            if len(re.findall(r"(?<![\w.])%s(?![\w])" % re.escape(figure), visible)) == 1:
                unique.append(figure)
            else:
                skipped.append(figure)
        # Each target costs one run of every page guard, so the sample is capped: enough to
        # prove the guards can fail, bounded so the self-test stays a check and not a suite.
        found = len(unique)
        if found > 12:
            unique = unique[:12]
            print("note  %d unique targets found, the first 12 are mutated" % found)
        caught, missed, uncaught = 0, [], []
        for figure in unique:
            broken = _break(original, figure)
            if _visible_text(broken) == visible:
                missed.append(figure)
                continue
            broken_path = os.path.join(tempfile.mkdtemp(), "index.html")
            with open(broken_path, "w", encoding="utf-8") as fh:
                fh.write(broken)
            rejected = any(_run(p, "--page", broken_path).returncode != 0 for p in page_guards)
            shutil.rmtree(os.path.dirname(broken_path), ignore_errors=True)
            if rejected:
                caught += 1
            else:
                uncaught.append(figure)
        floor = _floor()
        if skipped:
            print("note  %d figure(s) skipped as non-unique in the visible text, so not tests: %s"
                  % (len(skipped), ", ".join(skipped)))
        if missed:
            print("FAIL  %d mutation(s) did not change the visible text: %s"
                  % (len(missed), ", ".join(missed)))
            return 1
        if uncaught:
            print("note  no page guard rejects a break in: %s" % ", ".join(uncaught))
        print("%s %d of %d unique broken numbers rejected by a page guard (floor %d)"
              % ("ok  " if caught >= floor else "FAIL", caught, len(unique), floor))
        return 0 if caught >= floor else 1

    # No --page route: break the real page once, run every guard, restore it.
    caught = 0
    try:
        for figure in figures:
            with open(page, "w", encoding="utf-8") as fh:
                fh.write(_break(original, figure))
            if any(_run(p, *extra).returncode != 0 for p, extra in guards()):
                caught += 1
    finally:
        with open(page, "w", encoding="utf-8") as fh:
            fh.write(original)
    if caught:
        floor = _floor()
        print("%s %d of %d broken numbers rejected (page restored, floor %d)"
              % ("ok  " if caught >= floor else "FAIL", caught, len(figures), floor))
        return 0 if caught >= floor else 1

    # Some pages are rendered from a committed results file, so the page carries no
    # literal figure to break. Break the number in the file that owns it instead.
    candidates = []
    for pattern in ("bench/results.json", "results/measurement.json", "results/*.json",
                    "eval/results/*.json", "bench/results/summary.json", "runs/*.json",
                    "bench/data/*.json", "eval/*.json"):
        candidates += sorted(glob.glob(os.path.join(ROOT, pattern)))
    for path in candidates[:4]:
        with open(path, encoding="utf-8") as fh:
            data = fh.read()
        # Scramble every digit at once. A guard that ties the page to this file must
        # fail; if it does not, the file is not what the guard reads.
        broken = re.sub(r"\d", "9", data)
        try:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(broken)
            if any(_run(p, *extra).returncode != 0 for p, extra in guards()):
                print("ok   a guard rejected a scrambled figure file %s (restored)"
                      % os.path.relpath(path, ROOT))
                return 0
        finally:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(data)
    print("FAIL nothing failed when a number was broken: no guard can fail here",
          file=sys.stderr)
    return 1


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--self-test", action="store_true",
                        help="prove every page guard fails when a number is broken")
    parser.add_argument("--quiet", action="store_true")
    parser.add_argument("--failed-file", default="",
                        help="write the guards that failed, one per line, for a landing gate that "
                             "must not parse this run's prose")
    parser.add_argument("--undecided-file", default="",
                        help="write the guards that could not decide, one per line, for the same")
    parser.add_argument("--profile", default="", choices=["", "ci"],
                        help="ci skips the guards that cannot run in a build, by name, and "
                             "counts them in the verdict")
    args = parser.parse_args(argv)
    if args.self_test:
        return self_test()
    return run_all(verbose=not args.quiet, profile=args.profile,
                   failed_file=args.failed_file, undecided_file=args.undecided_file)


if __name__ == "__main__":
    sys.exit(main())
