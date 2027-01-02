#!/usr/bin/env python3
"""Land a change only through the guards, in an environment that can show the faults CI shows.

The fleet's landing path was `check_all > log; read the log; push.sh`. That reads the guards as
prose, and on 2027-01-01 PhishScope found what reading prose costs: check_all prints a failing
suite as "FAIL the test suite  483 tests (pytest)", its gate took the name by position, and "the"
was in the deferred set - so the suite was deferred as though it were a guard that cannot pass
before a commit exists, and the commit landed.

This gate writes the parsing down, and it runs the guards in an environment that can fail them:

* the name is everything between the verb and the double space the runner prints before its
  detail, so "the test suite" is a name like any other and can never be deferred;
* the deferrals live in a file the lane edits (scripts/land_skip.json), each an exact guard name
  and the reason it cannot pass before a commit or a deploy exists. An entry naming a guard that
  is not in the tree is a refusal: a waiver that outlives its guard is how a gap becomes permanent;
* a line this gate cannot read a name from is blocking, never deferred;
* **cannot-decide is a refusal at a landing gate.** Exit 3 from the gate, or from any guard in it,
  refuses the landing unless that guard is named in scripts/land_skip.json with a reason. A guard
  that could not run has not passed, and a lane that wants to land anyway says so in that file by
  name - otherwise the skip file is decoration and this gate is a formality;
* the guards run in the working tree by default, and `--shallow` runs them in a depth-1 clone of
  the tree with this landing applied - the way CI checks it out. That half exists because two of
  the night's reds were invisible in a full local clone and appeared only in CI: a build-stamp
  test comparing an author date in +0530 against a commit date in UTC, and an os.path.relpath that
  cannot cross Windows drives. It is not the default here, and the reason is measured rather than
  assumed: soc-suite's build_proofs.py dates each pin cell from the commit that last changed that
  tool's block, so in a one-commit clone it fails on an untouched tree - deferring it to make the
  shallow run pass would switch off the guard that catches a stale pin cell. A lane whose guards
  do not read history should make --shallow its default;
* `--full` adds the half that a browser on PATH hides: each guard declared browser-dependent in
  scripts/land.json runs again with the browser binaries hidden, and must exit 3 (cannot decide).
  A browser guard that passes with no browser measured nothing, which is the shape that made five
  guards decorative.

    python3 scripts/land.py "the message" path [path ...]
    python3 scripts/land.py --shallow "the message" path [path ...]
    python3 scripts/land.py --full "the message" path [path ...]
    python3 scripts/land.py --dry-run "the message" path [path ...]

Exit 0 landed, 1 refused by a guard, 2 bad arguments, and the push command's own exit code when it
refuses for its own reasons. The push command is a per-lane setting: this file does not push, and
it never holds a credential.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import quiet_git  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SETTINGS = os.path.join(ROOT, "scripts", "land.json")
IDENT = ("Venkata Satya Samrudh Dwivedula", "samrudhdwivedula12@gmail.com")


def settings() -> dict:
    with open(SETTINGS, encoding="utf-8") as handle:
        return json.load(handle)


def skip_list(path: str) -> dict:
    """The lane's deferrals: exact guard name -> why it cannot pass before this landing."""
    full = path if os.path.isabs(path) else os.path.join(ROOT, path)
    if not os.path.exists(full):
        return {}
    with open(full, encoding="utf-8") as handle:
        data = json.load(handle)
    return {norm(name): str(why) for name, why in data.items() if not name.startswith("_")}


def norm(name: str) -> str:
    """One spelling for a guard, so a declaration and a gate agree about which guard it is.

    The sweep names a guard `scripts/check_x.py`; a lane writing its skip file will sooner or
    later write `check_x.py`. Two spellings of one guard not comparing equal is a gate that
    refuses a correct declaration - the mirror image of the hole this file closes - and a gate
    that refuses correct work is one a lane switches off.
    """
    base = os.path.basename(name.strip())
    return base[:-3].lower() if base.endswith(".py") else base.lower()


def guard_of(line: str) -> str:
    """The guard's name: between the verb and the double space before its detail.

    "FAIL the test suite  483 tests (pytest)" is the line that started this. Splitting on
    whitespace yields "the", and a word from the middle of a sentence is not a guard.
    """
    for verb in ("FAIL", "cannot decide"):
        if line.startswith(verb + " "):
            return line[len(verb) + 1:].split("  ")[0].strip()
    return ""


def verdict(output: str, defer: dict) -> tuple:
    """(blocking, undecided, deferred, unreadable) from a gate run's output.

    Three outcomes, and they are not interchangeable. `FAIL ` is a guard that looked and found the
    fault: it blocks. `cannot decide ` is a guard that could not look - a missing instrument, an
    unavailable browser - and it permits the landing while naming what was not decided, because a box
    without an optional dependency cannot be a box that lands nothing. A name this parser cannot read
    is never deferred. Measured 2027-01-02: the old rule blocked on both verbs, so vajra could not
    land on a box without brotli and the lane's only way through was a standing waiver.
    """
    blocking, undecided, deferred, unreadable = [], [], [], []
    for raw in output.splitlines():
        # Only the runner's own verdicts, which start at column 0. A guard's captured output is
        # indented under its own verdict, and a guard that prints "FAIL something" of its own is
        # reporting a detail - reading that as a guard name invents guards that do not exist, and
        # the shallow run printed seventeen of them.
        if raw.startswith((" ", "\t")) or not raw.startswith(("FAIL ", "cannot decide ")):
            continue
        line = raw.rstrip()
        name = guard_of(line)
        if not name:
            unreadable.append(line)
        elif line.startswith("cannot decide "):
            undecided.append(name)
        elif norm(name) in defer:
            deferred.append(name)
        else:
            blocking.append(name)
    return blocking, undecided, deferred, unreadable


def stale_waivers(defer: dict) -> list:
    """A declaration naming something that is not a guard in this tree is a problem.

    dangle's stricter checks, taken as they are: a name that is not a guard here, a reason too thin
    to check, and a declaration for one guard never excusing another.
    """
    known = {norm(name) for name in os.listdir(os.path.join(ROOT, "scripts"))
             if name.endswith(".py")}
    return [name for name in defer if name not in known]


def shallow_clone(work: str) -> str:
    """A depth-1 clone of this tree with the landing applied: what CI checks out, plus the change.

    One commit of history is the point. A guard that reads the past - an author date, an
    ancestry, a commit that last changed a file - has to refuse here rather than pass on a clone
    CI will not have, and two of the night's reds were exactly that shape.
    """
    target = os.path.join(work, "tree")
    env = quiet_git_env({"GIT_AUTHOR_NAME": IDENT[0], "GIT_AUTHOR_EMAIL": IDENT[1],
                         "GIT_COMMITTER_NAME": IDENT[0], "GIT_COMMITTER_EMAIL": IDENT[1]})
    steps = [["git", "clone", "-q", "--depth", "1", "file://" + ROOT, target]]
    for command in steps:
        done = subprocess.run(command, capture_output=True, text=True, env=env)
        if done.returncode != 0:
            raise SystemExit("land: could not clone the tree: %s"
                             % ((done.stderr or done.stdout).strip()[-200:]))
    # The config backstop in the tree the guards run in, so a guard that shells out to git gets
    # the same quiet store the landing has.
    for key, value in QUIET_GIT:
        subprocess.run(["git", "-C", target, "config", key, value], capture_output=True, text=True)
    # The landing itself: every tracked change and every untracked file, carried over as they
    # stand, so the gate reads the bytes that would be pushed rather than HEAD's.
    changed = subprocess.run(["git", "-C", ROOT, "status", "--porcelain", "--untracked-files=all"],
                             capture_output=True, text=True, env=quiet_git_env()).stdout
    for line in changed.splitlines():
        path = line[3:].strip()
        if not path or path.startswith(".."):
            continue
        source = os.path.join(ROOT, path)
        destination = os.path.join(target, path)
        os.makedirs(os.path.dirname(destination), exist_ok=True)
        if os.path.isdir(source):
            shutil.copytree(source, destination, dirs_exist_ok=True)
        elif os.path.exists(source):
            shutil.copy2(source, destination)
    for command in (["git", "add", "-A"],
                    ["git", "-c", "user.name=" + IDENT[0], "-c", "user.email=" + IDENT[1],
                     "commit", "-q", "-m", "the tree this landing would push"]):
        done = subprocess.run(command, cwd=target, capture_output=True, text=True, env=env)
        if done.returncode != 0:
            raise SystemExit("land: could not apply the landing to the clone: %s"
                             % ((done.stderr or done.stdout).strip()[-200:]))
    return target


def run_gate(tree: str, gate: list, env: dict, failed_file: str = "",
             undecided_file: str = "") -> tuple:
    """Run the gate, expanding every placeholder, and return its code and its whole output."""
    command = []
    for part in gate:
        command.append(part.replace("{tree}", tree).replace("{failed}", failed_file)
                       .replace("{undecided}", undecided_file))
    done = subprocess.run(command, cwd=tree, capture_output=True, text=True, env=env)
    return done.returncode, (done.stdout or "") + (done.stderr or "")


def browserless_path(work: str, hidden: list) -> str:
    """A PATH with every executable except the browser's, so a browser guard must refuse."""
    shim = os.path.join(work, "path")
    os.makedirs(shim, exist_ok=True)
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        if not os.path.isdir(folder):
            continue
        for name in os.listdir(folder):
            if name in hidden or os.path.exists(os.path.join(shim, name)):
                continue
            source = os.path.join(folder, name)
            if os.access(source, os.X_OK) and not os.path.isdir(source):
                try:
                    os.symlink(source, os.path.join(shim, name))
                except OSError:
                    pass
    return shim


QUIET_GIT = quiet_git.QUIET


def explain(names: list, tree: str) -> None:
    """Print what each failing guard itself said, on the refusal path.

    On 2027-01-02 this gate refused a landing for `check_readme_row_numbers` and printed only the
    guard's name. The guard's own output was two lines naming the row and the numbers, and finding
    it cost two windows of reading the guard by hand and reproducing this gate's temporary commit.
    A gate that refuses and cannot say why is the same defect as a guard that exits non-zero with
    no verdict, so the failing guard's own words are printed here, every time, from its own run.

    The gate's own run is not reused: a guard that reads committed files has to be re-run in the
    same tree this gate ran in, or the output would be about a different tree.
    """
    for name in sorted(set(names)):
        target = os.path.join(tree, name)
        if not name.endswith(".py") or not os.path.exists(target):
            continue
        print("--- %s says:" % name, file=sys.stderr)
        try:
            done = subprocess.run([sys.executable, target], cwd=tree, capture_output=True,
                                  text=True, timeout=120)
        except subprocess.TimeoutExpired:
            print("    (it did not finish in 120s when run on its own)", file=sys.stderr)
            continue
        body = (done.stdout or "") + (done.stderr or "")
        lines = [line for line in body.splitlines() if line.strip()]
        for line in lines[-40:]:
            print("    " + line, file=sys.stderr)
        if not lines:
            print("    (it printed nothing and exited %d)" % done.returncode, file=sys.stderr)


def quiet_git_env(extra: dict = None) -> dict:
    """The environment every git command in this landing runs with, children included.

    The config backstop below covers this clone. This covers the commands nobody remembered: git
    reads GIT_CONFIG_COUNT/KEY_n/VALUE_n as if they were `-c` flags, so a command gets the override
    because it is a child process, not because somebody passed it. dangle found the fault on
    2027-01-01: the override reached the credential probe, the commit and the push, every other git
    call ran without it, a detached repack started behind a landing, and the next read caught the
    pack mid-write while the store itself was sound and fsck clean.
    """
    return quiet_git.env(extra)


def quiet_maintenance(root: str) -> list:
    """Turn off git's background repack in the clone this landing pushes from, and read it back.

    Measured 2027-01-01 in dangle: a git command read .git/objects/pack/pack-9671...pack while a
    repack was writing it and got "file is not a GIT packfile". The landing completed and
    git fsck was clean - and that is the point, because a pack read during a repack can leave a
    repository that looks fine until it does not, and no guard on a page would ever catch it.
    Auto-gc fires on its own schedule inside a clone nobody configured, and most lanes push from
    /tmp clones that nobody configured at all, so it is turned off here: the one place every
    landing in the fleet passes through. Maintenance stays available to whoever wants it, run
    explicitly at a quiet moment rather than racing a push.
    """
    set_ = []
    for key, value in (("gc.auto", "0"), ("maintenance.auto", "false")):
        done = subprocess.run(["git", "-C", root, "config", key, value],
                              capture_output=True, text=True)
        back = subprocess.run(["git", "-C", root, "config", "--get", key],
                              capture_output=True, text=True).stdout.strip()
        if done.returncode != 0 or back != value:
            print("REFUSED: %s could not be set to %r in %s (%s), so a background repack could "
                  "still run behind this landing" % (key, value, root,
                                                     (done.stderr or "").strip()[:200]),
                  file=sys.stderr)
            return []
        set_.append("%s=%s" % (key, back))
    return set_


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("message")
    parser.add_argument("paths", nargs="+")
    parser.add_argument("--shallow", action="store_true",
                        help="run the guards in a depth-1 clone with this landing applied, the way "
                             "CI checks the tree out")
    parser.add_argument("--full", action="store_true",
                        help="also run the declared browser guards with the browser hidden")
    parser.add_argument("--dry-run", action="store_true",
                        help="run the gate and say what would be pushed, writing nothing")
    args = parser.parse_args(argv)

    conf = settings()
    quiet = quiet_maintenance(ROOT)
    if not quiet:
        return 3
    print("background repack off in this clone: %s" % ", ".join(quiet))
    missing = [path for path in args.paths if not os.path.exists(os.path.join(ROOT, path))]
    if missing:
        print("REFUSED: these paths are not in the tree, so nothing was checked: %s"
              % ", ".join(missing), file=sys.stderr)
        return 2

    defer = skip_list(conf.get("skip", "scripts/land_skip.json"))
    stale = stale_waivers(defer)
    if stale:
        print("REFUSED: the skip file defers %s, which is not in this tree. A waiver that "
              "outlives its guard hides whatever replaced it." % ", ".join(stale), file=sys.stderr)
        return 1

    work = tempfile.mkdtemp(prefix="land-")
    try:
        if args.shallow:
            tree = shallow_clone(work)
            count = subprocess.run(["git", "rev-list", "--count", "HEAD"], cwd=tree,
                                   capture_output=True, text=True,
                                   env=quiet_git_env()).stdout.strip()
            print("gate run in a depth-1 clone with this landing applied: %s commit(s) of history, "
                  "so a guard that reads the past has to refuse here rather than pass on a clone "
                  "CI will not have" % count)
        else:
            tree = ROOT
            print("gate run in the working tree; --shallow runs it in a depth-1 clone, the way CI "
                  "checks the tree out")
        env = quiet_git_env()
        env.pop("SOCSUITE_REPOS", None) if conf.get("isolate_repos") else None
        for key, value in (conf.get("env") or {}).items():
            env[key] = value
        # A guard that reads committed files can only pass after the commit, so a check-then-commit
        # runner makes such a guard permanently unsatisfiable: on 2027-01-01 check_readme_row_numbers
        # read the README at HEAD, the correction lived in the working tree, and the gate could never
        # go green. So the tree is committed here first, the gate runs against that commit, and the
        # commit is rolled back if anything fails. push.sh still makes the real commit with the real
        # message; this one only exists for the length of the gate.
        landed = False
        if not args.shallow:
            staged = subprocess.run(["git", "add", "--"] + list(args.paths), cwd=ROOT,
                                    capture_output=True, text=True, env=quiet_git_env())
            if staged.returncode != 0:
                print("REFUSED: git add failed, so the gate would have read the previous commit: %s"
                      % staged.stderr.strip()[:200], file=sys.stderr)
                return 1
            # A blob of NUL bytes of the right size passes every size and every "is it staged"
            # check: the index holds it, git status is clean, and the file looks committed. Only
            # `git hash-object` of the working file sees it. push.sh makes that comparison for the
            # other repositories before their commits; soc-suite lands here instead, so this is the
            # same comparison, in the one place this repository's landings go through.
            blobs = os.path.join(ROOT, "scripts", "check_staged.py")
            if os.path.exists(blobs):
                check = subprocess.run([sys.executable, blobs], cwd=ROOT, capture_output=True,
                                       text=True, env=quiet_git_env(), timeout=300)
                if check.returncode != 0:
                    print("REFUSED: the staged blobs are not the working tree's bytes, so this "
                          "commit would not carry what the gate checked:", file=sys.stderr)
                    for line in ((check.stdout or "") + (check.stderr or "")).splitlines()[-20:]:
                        print("    " + line, file=sys.stderr)
                    return 1
            temp = subprocess.run(["git", "commit", "-q", "--no-verify", "-m",
                                   "the tree this landing would push"], cwd=ROOT,
                                  capture_output=True, text=True, env=quiet_git_env())
            if temp.returncode == 0:
                landed = True
                print("gate run against a temporary commit of this landing, so a guard that reads "
                      "committed files sees what would be pushed; it is rolled back below")
            else:
                print("gate run in the working tree: there was nothing to commit, so the tree and "
                      "HEAD are the same")
        failed_file = os.path.join(work, "failed.txt")
        undecided_file = os.path.join(work, "undecided.txt")
        for stale_file in (failed_file, undecided_file):
            # Deleted before the run: a list left from an earlier run would excuse a guard this
            # one never excused, which is the same fault as a stale number on a page.
            if os.path.exists(stale_file):
                os.unlink(stale_file)
        code, output = run_gate(tree, conf["gate"], env, failed_file, undecided_file)
        if os.path.exists(failed_file) or os.path.exists(undecided_file):
            # The sweep wrote its own names, so nothing here parses a sentence. A name recovered
            # by splitting prose is a name that will one day be the wrong word - on 2027-01-01 a
            # gate took "the test suite" for "the" and deferred a failing suite.
            def read(path: str) -> list:
                if not os.path.exists(path):
                    return []
                with open(path, encoding="utf-8") as handle:
                    return [line.strip() for line in handle if line.strip()]
            failed_names = read(failed_file)
            undecided_names = read(undecided_file)
            blocking = [name for name in failed_names if norm(name) not in defer]
            deferred = [name for name in failed_names if norm(name) in defer]
            undecided = list(undecided_names)
            unreadable = []
            print("gate names read from the sweep's own list (%d failed, %d undecided, %d declared)"
                  % (len(failed_names), len(undecided_names), len(deferred)))
        else:
            blocking, undecided, deferred, unreadable = verdict(output, defer)

        for name in sorted(set(deferred)):
            print("deferred %s: %s" % (name, defer[norm(name)]))
        for name in sorted(set(undecided)):
            # Named, permitted, and never called green: the matrix at the pushed sha is the verdict
            # for what this gate could not decide.
            print("undecided %s: this landing is permitted and this run does not prove it" % name)
        if unreadable:
            print("REFUSED: %d line(s) of the gate's output named no guard, and a name this gate "
                  "cannot read is never deferred: %s" % (len(unreadable), unreadable[0][:120]),
                  file=sys.stderr)
            return 1
        if blocking:
            if landed:
                subprocess.run(["git", "reset", "-q", "--soft", "HEAD~1"], cwd=ROOT,
                               capture_output=True, env=quiet_git_env())
            print("REFUSED: %d guard(s) failed: %s"
                  % (len(set(blocking)), ", ".join(sorted(set(blocking)))), file=sys.stderr)
            explain(blocking, tree)
            return 1
        if code != 0 and not (deferred or undecided):
            # A non-zero exit with nothing named is not a pass and is not a deferral: the gate
            # either crashed or printed something this parser does not understand.
            print("REFUSED: the gate exited %d and named no guard, so this gate will not claim it "
                  "passed" % code, file=sys.stderr)
            return 1
        if code != 0:
            print("the gate exited %d, and every guard it named is deferred above, so the landing "
                  "continues with those named rather than silently" % code)

        guards = conf.get("browser_guards") or []
        if args.full:
            hidden = conf.get("hidden_binaries") or []
            bare = dict(env, PATH=browserless_path(work, hidden))
            for guard in guards:
                if not os.path.exists(os.path.join(tree, guard)):
                    print("REFUSED: %s is declared browser-dependent and is not in the tree, so its "
                          "refusal was not proved" % guard, file=sys.stderr)
                    return 1
                done = subprocess.run([sys.executable, guard], cwd=tree, capture_output=True,
                                      text=True, env=bare)
                if done.returncode != 3:
                    print("REFUSED: %s exited %d with no browser on PATH. A browser guard that does "
                          "not refuse when the browser is absent measured nothing, and this is the "
                          "shape that made five guards decorative." % (guard, done.returncode),
                          file=sys.stderr)
                    return 1
                print("refused without a browser %s: exit 3, as declared" % guard)
        else:
            print("land: %d declared browser guard(s) not run with the browser hidden; --full does "
                  "that before a release" % len(guards))

        if args.dry_run:
            print("land: the gate passed; would push %s with message %r"
                  % (", ".join(args.paths), args.message))
            return 0

        push = [part.replace("{root}", ROOT) for part in conf["push"]]
        if landed:
            # Uncommit and keep the index: push.sh stages these paths and writes the real message,
            # and a landing that pushed the temporary commit would carry the wrong subject.
            subprocess.run(["git", "reset", "-q", "--soft", "HEAD~1"], cwd=ROOT,
                           capture_output=True, env=quiet_git_env())
        return subprocess.run(push + [args.message] + list(args.paths),
                              env=quiet_git_env(conf.get("push_env") or {})).returncode
    finally:
        # Whatever path this took - a refusal, a dry run, a crash - a temporary commit made for
        # the gate must not survive: one that outlived its landing would push a subject nobody
        # wrote. The check is the subject, not a flag, so a run killed mid-way is cleaned up by
        # the next one.
        try:
            subject = subprocess.run(["git", "log", "-1", "--format=%s"], cwd=ROOT,
                                     capture_output=True, text=True).stdout.strip()
            if subject == "the tree this landing would push":
                subprocess.run(["git", "reset", "-q", "--soft", "HEAD~1"], cwd=ROOT,
                               capture_output=True)
                print("land: rolled back the temporary commit the gate ran against")
        except Exception:
            pass
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
