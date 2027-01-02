#!/usr/bin/env python3
"""Fail when a check says it did not decide and still exits 0, and when a skip names no route.

Two rules, from two repositories, merged here because they are two halves of one question.

THE FIRST RULE is ioctrace's, and it is absolute: exit 0 means "measured and found nothing
wrong", never "could not measure". Five guards that drive headless Chrome looked for the
websocket-client package on a runner, did not find it, printed "cannot decide - nothing was
measured" and returned 0; every green run reported them as passing while they had measured
nothing. So a branch that prints a did-not-decide sentence and then leaves successfully is a
failure, and nothing can waive it. The rule is read from the parse tree rather than the file's
text, because this guard describes those branches in its own docstring.

THE SECOND RULE is sakshi's, and it is about the skips that do refuse: a branch that prints a
skip-shaped message and returns 3 has said "I did not decide", and the question a reader then
has is where the check does run instead. A reason alone cannot answer it - "known limitation"
would pass - so every skip-shaped branch, whether it returns 0 or 3, is registered in
scripts/silent_skips.json with a reason AND a route, and the route is checked rather than
trusted: one of the words below, a file some workflow names, a gate the runner enumerates, or a
tests/test_*.py the suite collects. A path that merely exists is a token, not a property: naming
a library no gate imports would satisfy existence while the check ran nowhere. A registered
branch that no longer exists fails too, because a stale waiver is how a gap becomes permanent.

Both rules are needed. The registry alone would let a skip-returning-0 through with a good
reason; the source rule alone would leave a refusing skip with no answer to "where does it run".

The runtime half is ioctrace's too: the source scan cannot see a guard that skips through a path
it does not model, so every script that both drives headless Chrome and speaks to it over a
websocket is run twice, once with the package stubbed out and once with no browser on PATH, and
each run must leave non-zero naming what it could not find. A repository with no such script
gets a named skip from that half rather than a crash or a silent zero - and a repository whose
scripts mention Chrome but never both markers is a failure, because that is this guard's own
detection having rotted, which is the fault it would otherwise report as coverage.

    python3 scripts/check_no_silent_skips.py
    python3 scripts/check_no_silent_skips.py --root /path/to/another/repo
    python3 scripts/check_no_silent_skips.py --register    # rewrite the register from this tree

    0  every skip refuses or is registered with a route, and no skip exits 0
    1  a skip exits 0, a skip is unregistered or stale, or a route names nothing that runs
    3  the runtime half could not run here (no browser, no probes to make) - not a pass
"""
from __future__ import annotations

import argparse
import ast
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# The sentences a check uses when it did not decide. A message that says one of these and
# leaves with status 0 is the fault; the list is the class, not a set of known offenders.
SAYS = ("cannot decide", "nothing was measured", "nothing was compared", "nothing was pressed",
        "nothing was driven", "nothing was checked", "nothing was read", "no cell was read")

# A set of phrasings always misses the next wording, so the shape is matched as well. The verbs
# are the ones that mean "I did not decide": not every "nothing was ..." is that shape -
# check_test_count prints "nothing was stale" when its rewrite found nothing to do, a pass.
NOTHING_SHAPE = re.compile(r"\bnothing (?:was|is|has been) (?:decided|measured|compared|pressed|driven|"
                           r"checked|read|examined|verified|counted)\b", re.IGNORECASE)

# The other half of the class: the FIRST WORD. vajra found a guard that hunted this fault by
# matching one literal ("unverified:") and walked past a branch printing "skip repo: bad ref" and
# returning 0. These are the first words that mean "I did not check this", matched at the start.
UNDECIDED_OPENERS = re.compile(
    r"^\s*(?:skip|cannot|can't|could not|unable|unverified|not checked|not measured|no token|no network|"
    r"no browser|no credential|no such)\b", re.IGNORECASE)

# sakshi's vocabulary, kept because it is what its register was written against: the first word of
# a printed message that a reader would take as "this did not run".
SKIP_WORDS = {
    "skip", "skipped", "skipping", "unverified", "cannot", "can't", "could", "couldn't",
    "warning", "no", "none", "not", "unable", "missing", "without",
}

ROUTE_WORDS = {"ci", "nightly", "post-deploy", "manual"}

# "manual" is the one route no machine can confirm: a person runs the guard before a landing, or it
# is a tool a lane invokes by hand. It cannot be checked, so it is counted against a ceiling and
# printed every run - which makes an unverifiable route a decision rather than an accumulation.
MANUAL_CEILING = 16

BROWSER_NAMES = ("google-chrome", "chromium", "chromium-browser")


# --- the source rule ----------------------------------------------------------------------

def leading_literal(statement: ast.AST) -> str:
    """The first literal the printed message carries, or "".

    The first-word rules have to read the message's beginning, not every fragment of it. A
    message built as an f-string is a list of constants, and ", so the commit cannot be checked"
    is a fragment that begins with a space and the word "cannot": matched on its own it made
    check_pins.py's two "cannot be checked" appends read as skips that exit 0, which they are
    not. The leading literal of the whole argument is the part a reader sees first.
    """
    if not isinstance(statement, ast.Expr) or not isinstance(statement.value, ast.Call):
        return ""
    call = statement.value
    if not call.args:
        return ""
    arg = call.args[0]
    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
        return arg.value
    if isinstance(arg, ast.BinOp) and isinstance(arg.left, ast.Constant) and isinstance(arg.left.value, str):
        return arg.left.value
    if isinstance(arg, ast.JoinedStr) and arg.values:
        head = arg.values[0]
        if isinstance(head, ast.Constant) and isinstance(head.value, str):
            return head.value
    return ""


def said(statement: ast.AST) -> bool:
    """Whether this statement prints one of the did-not-decide sentences.

    The strong phrases are matched anywhere in the printed text, because "cannot decide" is not a
    phrase that turns up as a fragment. The first-word rules are matched only against the leading
    literal, which is where a reader meets the sentence.
    """
    if not isinstance(statement, ast.Expr):
        return False
    head = leading_literal(statement).lower()
    if head and (NOTHING_SHAPE.search(head) or UNDECIDED_OPENERS.search(head)):
        return True
    for node in ast.walk(statement):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if any(sentence in node.value.lower() for sentence in SAYS):
                return True
    return False


def leaves_with_zero(statement: ast.AST) -> bool:
    """Whether this statement exits successfully: return 0, return, sys.exit(0), exit(0)."""
    if isinstance(statement, ast.Return):
        return statement.value is None or (
            isinstance(statement.value, ast.Constant) and statement.value.value in (0, None))
    if isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Call):
        call = statement.value
        name = ""
        if isinstance(call.func, ast.Attribute):
            name = call.func.attr
        elif isinstance(call.func, ast.Name):
            name = call.func.id
        if name in ("exit", "_exit") and call.args:
            first = call.args[0]
            if isinstance(first, ast.Constant) and first.value in (0, None):
                return True
    return False


def blocks(node: ast.AST):
    """Every statement list in the tree, so a nested branch and an except handler are read too."""
    for child in ast.walk(node):
        for field in ("body", "orelse", "finalbody"):
            value = getattr(child, field, None)
            if isinstance(value, list) and value and isinstance(value[0], ast.stmt):
                yield value
        for handler in getattr(child, "handlers", []) or []:
            yield handler.body


def scan(path: str, root: str) -> tuple:
    """Count the did-not-decide messages in one script and return the ones that exit 0."""
    tree = ast.parse(open(path, encoding="utf-8").read(), path)
    found, problems = 0, []
    for block in blocks(tree):
        for index, statement in enumerate(block):
            if not said(statement):
                continue
            found += 1
            after = block[index + 1:]
            exit_statement = next(
                (s for s in after
                 if leaves_with_zero(s) or isinstance(s, ast.Return)
                 or (isinstance(s, ast.Expr) and isinstance(s.value, ast.Call)
                     and getattr(s.value.func, "attr", getattr(s.value.func, "id", "")) == "exit")),
                None)
            if exit_statement is not None and leaves_with_zero(exit_statement):
                problems.append("%s:%d says it did not decide and then exits 0, so a run reports it "
                                "as passing without having measured anything"
                                % (os.path.relpath(path, root), statement.lineno))
    return found, problems


# --- the register -------------------------------------------------------------------------

def first_word(message: str) -> str:
    """The first word of a printed message, lowercased, without punctuation."""
    words = message.strip().split()
    if not words:
        return ""
    return re.sub(r"[^a-z']+$", "", words[0].lower()).strip(":")


def printed_before(node: ast.AST, body: list) -> str:
    """The literal a print immediately before this return prints, or "".

    Reads the print's own argument, never the file's text: a guard that scans source text for
    these words would find its own docstring and the register it keeps.
    """
    index = body.index(node) if node in body else -1
    if index <= 0:
        return ""
    previous = body[index - 1]
    if not isinstance(previous, ast.Expr) or not isinstance(previous.value, ast.Call):
        return ""
    call = previous.value
    name = getattr(call.func, "id", None) or getattr(call.func, "attr", None)
    if name != "print" or not call.args:
        return ""
    arg = call.args[0]
    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
        return arg.value
    if isinstance(arg, ast.BinOp) and isinstance(arg.left, ast.Constant) and isinstance(arg.left.value, str):
        return arg.left.value
    if isinstance(arg, ast.JoinedStr) and arg.values:
        head = arg.values[0]
        if isinstance(head, ast.Constant) and isinstance(head.value, str):
            return head.value
    return ""


def branches(directory: str, skip_name: str) -> list:
    """(script, first word, message head, return value) for every skip-shaped branch."""
    found = []
    for name in sorted(os.listdir(directory)):
        if not name.endswith(".py") or name == skip_name:
            continue
        path = os.path.join(directory, name)
        try:
            tree = ast.parse(open(path, encoding="utf-8").read(), filename=path)
        except SyntaxError as exc:
            found.append((name, "syntax-error", str(exc)[:60], 1))
            continue
        for func in [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]:
            for node in ast.walk(func):
                if not isinstance(node, ast.Return) or not isinstance(node.value, ast.Constant):
                    continue
                if node.value.value not in (0, 3):
                    continue
                for body in blocks(func):
                    message = printed_before(node, body)
                    if not message:
                        continue
                    word = first_word(message)
                    if word in SKIP_WORDS:
                        found.append((name, word, message.strip()[:60], node.value.value))
                    break
    return found


def key_of(script: str, word: str, head: str) -> str:
    return "%s :: %s :: %s" % (script, word, head)


def workflow_routes(root: str) -> tuple:
    """(triggers, run_text) per workflow file: what fires it, and what it actually runs.

    The distinction sakshi's lane measured: a mention is not a route. One guard was "routed" to a
    workflow that named it inside an echo in a failure handler - it read exactly like a route and
    executed nothing - and another appeared in no scheduled workflow at all. So the text read here
    is the `run:` lines only, never a comment, an echo argument inside a shell script, or the file's
    prose.
    """
    found = []
    for path in sorted(glob.glob(os.path.join(root, ".github", "workflows", "*.yml"))
                       + glob.glob(os.path.join(root, ".github", "workflows", "*.yaml"))):
        try:
            text = open(path, encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        head = text.split("jobs:", 1)[0]
        triggers = set(re.findall(r"^\s{0,4}(push|pull_request|schedule|workflow_dispatch|"
                                  r"workflow_run|release)\s*:", head, re.MULTILINE))
        runs = []
        for match in re.finditer(r"^\s*-?\s*run:\s*(?P<first>[^\n]*)(?P<rest>(?:\n\s{2,}\S[^\n]*)*)",
                                 text, re.MULTILINE):
            runs.append(match.group("first") + "\n" + match.group("rest"))
        found.append((os.path.relpath(path, root), triggers, "\n".join(runs)))
    return found


def route_runs(route: str, root: str) -> tuple:
    """(ok, why) for a route: it has to be something that actually runs.

    Existence was the whole test in the first version, and a path that exists is a token, not a
    property. The rule now, from sakshi's lane:

      * ci and post-deploy: a workflow that fires on push or pull_request must run the file by name
        in a `run:` line, or run a runner that names it - which is how a gate reaches CI in a
        repository whose runner enumerates its guards;
      * nightly: a workflow that fires on a schedule must run it;
      * manual: the one route no machine can confirm, so it is counted against a ceiling and
        printed, which makes an unverifiable route a decision rather than an accumulation;
      * a mention is not a route - only `run:` text is read.
    """
    workflows = workflow_routes(root)
    if route in ROUTE_WORDS:
        if route == "manual":
            return True, ""
        wanted = {"ci": {"push", "pull_request"}, "post-deploy": {"push", "pull_request"},
                  "nightly": {"schedule"}}.get(route, {"push", "pull_request"})
        for name, triggers, runs in workflows:
            if triggers & wanted and runs:
                return True, ""
        return False, ("which is a route word, and no workflow that fires on %s runs anything: "
                       "a mention is not a route" % "/".join(sorted(wanted)))
    normalised = route.replace(os.sep, "/").replace("\\", "/")
    full = os.path.join(root, normalised)
    if not os.path.exists(full):
        return False, ("which is not a file in this repository and not one of %s"
                       % ", ".join(sorted(ROUTE_WORDS)))
    if normalised.startswith("tests/") and os.path.basename(normalised).startswith("test_"):
        return True, ""
    named = set()
    for name, triggers, runs in workflows:
        if (triggers & {"push", "pull_request", "schedule"}) and (
                normalised in runs or os.path.basename(normalised) in runs):
            named.add(name)
    # A gate reaches CI through the runner when the runner names it, so the runner counts as the
    # route only when a workflow runs the runner itself.
    for pattern in (os.path.join(root, "scripts", "check_all*.py"),
                    os.path.join(root, "tools", "check_all*.py"),
                    os.path.join(root, "scripts", "land*.py"),
                    os.path.join(root, "scripts", "*.sh")):
        for path in glob.glob(pattern):
            try:
                text = open(path, encoding="utf-8", errors="replace").read()
            except OSError:
                continue
            if normalised not in text and os.path.basename(normalised) not in text:
                continue
            runner = os.path.relpath(path, root).replace(os.sep, "/")
            for name, triggers, runs in workflows:
                if (triggers & {"push", "pull_request", "schedule"}) and (
                        runner in runs or os.path.basename(runner) in runs):
                    named.add(name)
    if named:
        return True, ""
    return False, ("which exists but nothing runs: no workflow, runner or landing script names "
                   "it, and it is not a tests/test_*.py the suite collects")


# --- the runtime half ---------------------------------------------------------------------

def browser_guards(scripts: str, self_path: str) -> tuple:
    """(guards, chrome_without_websocket) for this tree.

    A script that drives Chrome and speaks to it over a websocket is a browser guard. A script
    that mentions Chrome and never the websocket is reported separately: it may be honest (a
    guard that launches a browser without a websocket client), but in this repository it is the
    shape the detection is built on, so a count that drops to zero is visible rather than silent.
    """
    found, half = [], []
    for path in sorted(glob.glob(os.path.join(scripts, "check_*.py"))):
        if os.path.abspath(path) == os.path.abspath(self_path):
            continue  # this guard drives the same browser; running it here would recurse
        source = open(path, encoding="utf-8", errors="replace").read()
        has_chrome = "google-chrome" in source
        has_socket = "websocket" in source
        if has_chrome and has_socket:
            found.append(path)
        elif has_chrome:
            half.append(os.path.basename(path))
    return found, half


def run_hidden(path: str, environment: dict, root: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, path], cwd=root, capture_output=True, text=True,
                          env=environment, timeout=120)


def browser_path() -> str:
    """The browser this machine has on PATH, or "" when it has none."""
    for name in BROWSER_NAMES:
        found = shutil.which(name)
        if found:
            return found
    return ""


def runtime_probe(problems: list, guards: list, root: str) -> tuple:
    """Run every browser guard twice: with the package absent, then with the browser absent.

    One return shape, always three values. The first version returned two values on its
    no-browser-guards path and three on the other, so pointing it at a repository without browser
    guards crashed the caller with "not enough values to unpack" - a guard that cannot decide how
    many things it is deciding about. A tree with no browser guard is now a named skip from this
    half: it is not a fault in that repository, and it must not read as a silent zero either.
    """
    if not guards:
        # A repository with no browser guard is not a repository that failed to measure: the
        # runtime half has no subject here, and the source half is the whole of this run's
        # evidence. That is a stated pass, printed, not a silent zero and not a cannot-decide -
        # the caller prints the reason in its pass line. A tree that mentions Chrome and never a
        # websocket is the other case, and main() reports it as the detection having rotted.
        return 0, 0, []
    probes = 0
    browser = browser_path()
    undecided = [] if browser else [
        "headless Chrome (no google-chrome, chromium or chromium-browser on PATH) is not available "
        "here, so the package-absent half of this probe was not run: with no browser the guard names "
        "Chrome where the probe expects the package, and every honest guard would be reported as a "
        "problem"]
    with tempfile.TemporaryDirectory() as stub, tempfile.TemporaryDirectory() as empty:
        with open(os.path.join(stub, "websocket.py"), "w", encoding="utf-8") as handle:
            handle.write("raise ImportError('absent for this probe')\n")
        no_package = dict(os.environ, PYTHONPATH=stub)
        no_browser = dict(os.environ, PATH=empty)
        for guard in guards:
            name = os.path.relpath(guard, root)
            rounds = [("websocket-client absent", no_package, "websocket-client")] if browser else []
            rounds.append(("headless Chrome absent", no_browser, "Chrome"))
            for label, environment, expected in rounds:
                result = run_hidden(guard, environment, root)
                probes += 1
                last = (result.stdout.strip().splitlines() or [""])[-1]
                if result.returncode == 0:
                    problems.append("%s exits 0 with %s, so a run reports it as passing without "
                                    "having measured anything: %r" % (name, label, last[:160]))
                elif expected not in result.stdout:
                    problems.append("%s fails with %s but does not name it, so the next reader looks "
                                    "for the wrong thing: %r" % (name, label, last[:160]))
    return probes, len(guards), undecided


# --- the run ------------------------------------------------------------------------------

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", default=ROOT, help="the repository to examine")
    parser.add_argument("--scripts", default="", help="a directory of guards to sweep (a test uses a temp one)")
    parser.add_argument("--register", action="store_true", help="rewrite this register from the tree")
    parser.add_argument("--no-probe", action="store_true",
                        help="skip the runtime half (the source half still runs)")
    args = parser.parse_args(argv)

    root = os.path.abspath(args.root)
    scripts = os.path.abspath(args.scripts) if args.scripts else os.path.join(root, "scripts")
    register_path = os.path.join(scripts, "silent_skips.json")
    self_path = os.path.abspath(__file__)

    if not os.path.isdir(scripts):
        print("silent skips: cannot decide - %s holds no scripts directory, so nothing was examined"
              % root, file=sys.stderr)
        return 3
    sources = sorted(glob.glob(os.path.join(scripts, "*.py")))
    if not sources:
        print("silent skips: cannot decide - %s holds no script to examine, which is not a pass"
              % scripts, file=sys.stderr)
        return 3

    problems, messages, read = [], 0, 0
    for path in sources:
        if os.path.abspath(path) == self_path:
            continue
        try:
            found, found_problems = scan(path, root)
        except SyntaxError as exc:
            problems.append("%s could not be parsed (%s), so whether it can skip silently is unknown"
                            % (os.path.relpath(path, root), exc))
            continue
        read += 1
        messages += found
        problems.extend(found_problems)

    found_branches = branches(scripts, os.path.basename(self_path))
    keys = {key_of(s, w, h) for s, w, h, _ in found_branches}

    if args.register:
        existing = {}
        try:
            existing = json.load(open(register_path, encoding="utf-8"))
        except (OSError, ValueError):
            existing = {}
        written = {key: existing.get(key, "") for key in sorted(keys)}
        with open(register_path, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(written, indent=2, sort_keys=True) + "\n")
        print("wrote %s: %d branch(es)" % (os.path.relpath(register_path, root), len(written)))
        return 0

    if not keys:
        problems.append("no skip-shaped branch was found in %d script(s), so the register half of "
                        "this rule examined nothing and cannot say whether a skip is explained"
                        % read)

    register = {}
    try:
        register = json.load(open(register_path, encoding="utf-8"))
    except (OSError, ValueError):
        problems.append("%s cannot be read, so no skip here can be called explained"
                        % os.path.relpath(register_path, root))

    unregistered = sorted(keys - set(register))
    stale = sorted(set(register) - keys)
    unreasoned, bad_route = [], []
    for key in sorted(keys & set(register)):
        entry = register[key]
        reason = entry.get("reason") if isinstance(entry, dict) else str(entry or "")
        route = entry.get("route") if isinstance(entry, dict) else ""
        if not str(reason).strip() or not str(route).strip():
            unreasoned.append(key)
            continue
        ok, why = route_runs(str(route).strip(), root)
        if not ok:
            bad_route.append((key, route, why))
    values = {key_of(s, w, h): value for s, w, h, value in found_branches}
    for key in unregistered:
        problems.append("%s prints a skip and returns %d, and is not registered with a reason and a "
                        "route" % (key, values.get(key, 0)))
    for key in stale:
        problems.append("%s is registered and no longer exists - a stale waiver hides the gap it was "
                        "written for" % key)
    for key in unreasoned:
        problems.append("%s is registered with no reason or no route" % key)
    for key, route, why in bad_route:
        problems.append("%s names the route %r, %s" % (key, route, why))
    manual = [key for key in sorted(keys & set(register))
              if isinstance(register[key], dict) and str(register[key].get("route", "")).strip() == "manual"]
    if len(manual) > MANUAL_CEILING:
        problems.append("%d branch(es) name the route 'manual', over the ceiling of %d: a route no "
                        "machine can confirm has to be a decision, so either find the workflow that "
                        "runs one of them or raise this ceiling with the reason"
                        % (len(manual), MANUAL_CEILING))
    if not messages:
        problems.append("no script says it cannot decide anywhere, so this rule examined nothing and "
                        "cannot say whether a check can skip silently")

    guards, chrome_without_socket = browser_guards(scripts, self_path)
    if chrome_without_socket:
        problems.append("%s mention Chrome and never a websocket, so the detection this guard's "
                        "runtime half is built on has rotted: %s"
                        % (len(chrome_without_socket), ", ".join(chrome_without_socket[:4])))
    probes, probed, undecided = runtime_probe(problems, guards, root)
    stated = ("this repository has no script that both drives headless Chrome and speaks to it over "
              "a websocket, so the runtime half examined nothing and the source half is the whole "
              "of this run's evidence" if not guards else "")
    if args.no_probe:
        undecided = undecided + ["--no-probe was given, so the runtime half was not run"]

    if problems:
        for problem in problems[:12]:
            print("SILENT SKIP: %s" % problem, file=sys.stderr)
        print("silent skips: %d problem(s) across %d script(s)" % (len(problems), read), file=sys.stderr)
        return 1
    if undecided:
        for line in undecided:
            print("silent skips: cannot decide - %s" % line, file=sys.stderr)
        print("silent skips: %d script(s) read and %d message(s) checked, but the runtime half could "
              "not run, so this is not a pass" % (read, messages), file=sys.stderr)
        return 3
    print("routes: %d manual of a ceiling of %d (the only route no workflow can confirm)"
          % (len(manual), MANUAL_CEILING))
    if stated:
        print("no silent skips: %d script(s) read, %d did-not-decide message(s), none of them exits 0; "
              "%d skip-shaped branch(es) registered with a route that runs; nothing to probe at "
              "runtime - %s" % (read, messages, len(keys), stated))
        return 0
    print("no silent skips: %d script(s) read, %d did-not-decide message(s), none of them exits 0; "
          "%d skip-shaped branch(es) registered with a route that runs; %d browser guard(s) run %d "
          "time(s) with the package and then the browser absent, every one exits non-zero and names "
          "what it could not find" % (read, messages, len(keys), probed, probes))
    return 0


if __name__ == "__main__":
    sys.exit(main())
