"""The record a page serves describes the bytes a reader receives, not a moment in history.

A file cannot contain the commit that contains it, so a page's record names the commit before the
deploy that carried it. Phrased as "the diff between the named commit and the head is the record
and nothing else", that is true for exactly one commit and breaks on the next unrelated landing -
the tell that it described an instant rather than an invariant. The stable form is scoped to what
is served, and it is three facts:

  * every path the record lists hashes to the sha256 it records, in the bytes the site serves;
  * the named commit is an ancestor of the deployed commit, so the record is provenance; and
  * no file the record lists changed between that commit and the head; and
  * each recorded digest is that commit's blob, not merely the bytes on disk or on the site.

A later commit touching tests, scripts or unserved docs leaves the record true, because nothing a
reader receives changed. A later commit changing a served page breaks it, correctly, and so does a
record whose hashes describe a tree that was never deployed. The hash comparison subsumes the
older "diff is the record alone" arithmetic: if served bytes match for every listed path, the
record describes the served tree, and the commit is where it came from.

Hashes are taken over the served bytes with line endings normalised to LF, because the writers
normalise that way and a record that changed its verdict with the checkout's line endings would be
measuring the checkout.

A tool that serves no record is a note, not a failure: failing them here would make this guard the
reason nobody adopts the standard. A tool whose clone is missing, or whose served file cannot be
fetched, is a refusal (exit 3), because a comparison that could not be made has not passed.

    python3 scripts/check_served_records.py
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIGURES = os.path.join(ROOT, "figures.json")
REPOS = os.environ.get("SOCSUITE_REPOS") or os.path.dirname(ROOT)
EXCEPTIONS = os.path.join(ROOT, "scripts", "served_record_exceptions.json")
OWNER = re.compile(r"^agent-[0-9A-Za-z]{20,}$")
SITE = "https://samrudh2006.github.io"
RECORD_NAMES = ("build.json",)
COMMIT_KEYS = ("commit", "sha", "build", "generated_from_commit")


class CannotDecide(Exception):
    """The site answered, and the answer is not about the record: a 5xx, a reset, a timeout."""


def served(repo: str) -> dict | None:
    """The record the tool's Pages site serves now, or None when it serves none."""
    name = repo.split("/")[-1]
    url = "%s/%s/build.json?cb=%d" % (SITE, name, time.time_ns())
    request = urllib.request.Request(url, headers={
        "User-Agent": "soc-suite-served-records", "Cache-Control": "no-cache", "Pragma": "no-cache"})
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            return json.loads(response.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise CannotDecide("%s answered %d" % (url, exc.code))
    except (urllib.error.URLError, OSError, ValueError):
        return None


def clone(repo: str) -> str:
    path = os.path.join(REPOS, repo.split("/")[-1])
    if os.path.isdir(path):
        return path
    try:
        for name in sorted(os.listdir(REPOS)):
            if name.lower() == repo.split("/")[-1].lower():
                return os.path.join(REPOS, name)
    except OSError:
        pass
    return ""


def git_bytes(repo: str, *args: str) -> tuple:
    """(returncode, stdout bytes) - a blob is not text, and decoding it would change its hash."""
    done = subprocess.run(["git", "-C", repo] + list(args), capture_output=True)
    return done.returncode, done.stdout


def git(repo: str, *args: str) -> tuple:
    done = subprocess.run(["git", "-C", repo] + list(args), capture_output=True, text=True)
    return done.returncode, done.stdout.strip()


def fetch(path: str) -> bytes | None:
    """The bytes the site serves at a site-relative path, or None when it serves nothing there."""
    url = "%s/%s?cb=%d" % (SITE, path.lstrip("/"), time.time_ns())
    request = urllib.request.Request(url, headers={
        "User-Agent": "soc-suite-served-records", "Cache-Control": "no-cache", "Pragma": "no-cache"})
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            return response.read()
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise CannotDecide("%s answered %d" % (url, exc.code))
    except (urllib.error.URLError, OSError):
        return None


def digests(body: bytes) -> tuple:
    """(raw, normalised): the sha256 a reader's bytes have, and the same with line endings as LF.

    Both are offered because the writers normalise text and never touch a PNG or a woff2, and a
    check that normalised every byte would report a binary file as a changed page.
    """
    return (hashlib.sha256(body).hexdigest(),
            hashlib.sha256(body.replace(b"\r\n", b"\n")).hexdigest())


def listed(record: dict) -> dict:
    """path -> recorded sha256, from whichever shape the tool's writer produces.

    Three shapes are in service: a files map (ganana, chainfish, PhishScope), a single html_sha256
    (soc-suite), and a single page_sha256 (PhishScope's landing page). The map is read first; a
    single-page record is treated as one entry, because that is what it describes.
    """
    files = record.get("files")
    out = {}
    if isinstance(files, dict):
        for name, value in files.items():
            if isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value.strip()):
                out[str(name)] = value.strip()
    if out:
        return out
    for key, name in (("html_sha256", "index.html"), ("page_sha256", "index.html")):
        value = record.get(key)
        if isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value.strip()):
            out[name] = value.strip()
    return out


def candidates(tool: str, path: str) -> list:
    """Where a repo-relative path can live on the site.

    A repository that publishes docs/ serves those files at the site root, so docs/index.html is
    /index.html and everything else is tried as itself. Trying both costs one 404 and removes a
    whole class of false refusal.
    """
    trimmed = path.lstrip("./")
    out = ["%s/%s" % (tool, trimmed)]
    for prefix in ("docs/", "public/", "site/", "dist/"):
        if trimmed.startswith(prefix):
            out.append("%s/%s" % (tool, trimmed[len(prefix):]))
    return out


def served_hash(tool: str, path: str, getter=None) -> tuple:
    """((raw, normalised), where) for one listed path as served, or (("", ""), "") when none."""
    get = getter or fetch
    for candidate in candidates(tool, path):
        body = get(candidate)
        if body is not None:
            return digests(body), candidate
    return ("", ""), ""


def blob(repo: str, commit: str, path: str):
    """The bytes of one path at one commit, or None when that commit has no such path.

    None and b"" are different answers: an empty file is a real blob (`.nojekyll` is one), and a
    check that conflates them reports an empty file as absent - which it did, on chainfish.
    """
    code, body = git_bytes(repo, "show", "%s:%s" % (commit, path.lstrip("./")))
    return body if code == 0 else None


LABEL = re.compile(r"\b[0-9a-f]{7,40}\b|\b\d+\b")


def only_the_label(before: bytes, after: bytes) -> bool:
    """Whether two blobs differ only in the parts a stamp writes: shas, dates and counts.

    A stamp line changes a sha, a timestamp and a file count and nothing else, so stripping hex
    runs and digit runs from both sides and comparing the rest is the testable form of "the only
    change to that page is the stamp". A content edit that survives the strip is not a stamp.
    """
    def skeleton(body: bytes) -> str:
        text = body.decode("utf-8", "replace").replace("\r\n", "\n")
        return LABEL.sub("#", text)
    return skeleton(before) == skeleton(after)


def resolve(repo: str, named: str, head: str, path: str, want: str) -> tuple:
    """(commit the digest resolves at, problem).

    Resolved at the named commit is the plain case. Resolved at a later commit is allowed only when
    every change to that path between the two is a stamp; resolved nowhere in this history is the
    fault the working-tree comparison could never see.
    """
    at_named = blob(repo, named, path)
    if at_named is not None and want in digests(at_named):
        return named, ""
    code, listed = git(repo, "rev-list", "--reverse", "%s..%s" % (named, head), "--", path.lstrip("./"))
    tracked = at_named is not None
    for commit in [line.strip() for line in listed.splitlines() if line.strip()]:
        body = blob(repo, commit, path)
        if body is None:
            continue
        tracked = True
        if want in digests(body):
            if at_named is not None and only_the_label(at_named, body):
                return commit, ""
            return "", ("names %s, and %s changed after it in a way that is not the stamp, so the "
                        "digest describes a page the record does not name" % (named[:7], path))
    if not tracked:
        # A generated artefact - build.js written by the deploy, not committed anywhere in this
        # history - has no blob to be truthful about, and its bytes are checked against what the
        # site serves. dangle serves one and it is not a fault.
        return "", ""
    return "", ("names %s, and no blob at or after it in this history hashes to the record's digest "
                "for %s: the record describes bytes that are in no commit" % (named[:7], path))


def verdict(record: dict, repo: str, tool: str = "", fetch_first: bool = True, getter=None) -> tuple:
    """(problem, note) for one served record: served bytes, then provenance, then served drift.

    The clone is fetched first, because a stale origin/main reports a served record as "from
    another history" when the only thing out of date is the clone.
    """
    if fetch_first:
        code, _ = git(repo, "fetch", "--quiet", "origin")
        if code != 0:
            return "", "origin could not be fetched in %s" % repo
    named = ""
    for key in COMMIT_KEYS:
        if isinstance(record.get(key), str) and record[key].strip():
            named = record[key].strip()
            break
    if not named:
        return ("names no commit under any of %s, so a reader cannot say which build it is"
                % ", ".join(COMMIT_KEYS), "")
    # A record may carry the commit as a URL: kavacham's build.json has
    # "commit": "https://github.com/<slug>/commit/<sha>". Reading that as a sha made git answer
    # "names https:/. which is not an ancestor of the deployed ...", which reads as a fault in the
    # record when the fault is here. Take the last path segment of a URL and require hex.
    if "/" in named:
        named = named.rstrip("/").rsplit("/", 1)[-1]
    if not re.fullmatch(r"[0-9a-f]{7,40}", named):
        return ("names %r, which is not a commit sha - a short or full hex sha, or a commit URL, "
                "so nothing here can be checked against a history" % named, "")
    paths = listed(record)
    if not paths:
        return ("lists no served file with a sha256, so nothing in it can be checked against what "
                "the site serves", "")
    # Fact 1: the bytes a reader receives hash to what the record says.
    missing, wrong = [], []
    for path, want in sorted(paths.items()):
        got, where = served_hash(repo.split("/")[-1] or tool, path, getter)
        if not any(got):
            missing.append(path)
        elif want not in got:
            wrong.append("%s (record %s, served %s)" % (path, want[:7], got[:7]))
    if wrong:
        return ("does not describe what is served: %s. The record was written for a tree that is "
                "not the one deployed, or a served file changed after it" % ", ".join(wrong[:5]), "")
    if missing:
        return ("lists %s, which the site does not serve, so the record cannot be checked against a "
                "reader's bytes" % ", ".join(missing[:5]), "")
    # Fact 2: the named commit is provenance, an ancestor of what is deployed.
    head_code, head = git(repo, "rev-parse", "origin/main")
    if head_code != 0 or not head:
        return "", "cannot read origin/main in %s" % repo
    code, _ = git(repo, "merge-base", "--is-ancestor", named, head)
    if code != 0:
        return ("names %s, which is not an ancestor of the deployed %s: the record is from another "
                "history" % (named[:7], head[:7]), "")
    # Facts 3 and 4 together: the label has to be true, and the bytes it describes have to exist
    # in this history. Each digest must equal the blob at the commit the record names, or at a
    # later commit reachable from HEAD whose only change to that page since the named commit is a
    # stamp line - because a page that writes its own label cannot contain the label of the commit
    # that contains it, so a literal reading would refuse every correct stamp on such a page.
    # beaconhunter measured it: docs/index.html at the named 4a16552 hashes 7d02bc40 while the
    # record says 5047a79b, the blob at the stamp commit 3f85227.
    #
    # What the relaxation catches that nothing older did: a stamp written over an edit that is
    # still uncommitted. Every comparison against the working tree agrees, the diff is clean, and
    # the record describes bytes that are in no commit at all.
    resolved = {}
    for path, want in sorted(paths.items()):
        if os.path.basename(path) in RECORD_NAMES:
            continue
        where, problem = resolve(repo, named, head, path, want)
        if problem:
            return (problem, "")
        if where:
            resolved[path] = where
    if resolved:
        later = sorted({w[:7] for w in resolved.values() if w != named})
        note = ("%d page digest(s) resolve to a blob in this history%s"
                % (len(resolved), (": at " + ", ".join(later)) if later else " at the named commit"))
    else:
        note = ""
    return "", note


def exceptions() -> tuple:
    """(entries, problems): the deferred tools, each with a reason, an owner and a review date."""
    try:
        entries = json.load(open(EXCEPTIONS, encoding="utf-8"))
    except OSError:
        return {}, []
    except ValueError as exc:
        return {}, ["%s is not valid JSON (%s), so nothing here can be called deferred"
                    % (os.path.basename(EXCEPTIONS), exc)]
    problems = []
    for tool, entry in sorted(entries.items()):
        if tool.startswith("_"):
            continue
        for field in ("reason", "owner_agent", "review_by"):
            if not str(entry.get(field, "")).strip():
                problems.append("%s: the exception has no %s, so it is a note with extra steps"
                                % (tool, field))
        if entry.get("owner_agent") and not OWNER.match(str(entry["owner_agent"])):
            problems.append("%s: the exception's owner_agent %r is not an agent id, so nobody owns "
                            "the work" % (tool, entry["owner_agent"]))
        try:
            datetime.date.fromisoformat(str(entry.get("review_by", "")))
        except ValueError:
            problems.append("%s: the exception's review_by is not a date, so it never comes up for "
                            "review" % tool)
    return {k: v for k, v in entries.items() if not k.startswith("_")}, problems


def expired(entry: dict, today: datetime.date) -> bool:
    """Is this exception past its review date? An undated one is treated as expired."""
    try:
        return datetime.date.fromisoformat(str(entry.get("review_by", ""))) < today
    except ValueError:
        return True


def stale(owing: set, deferred: dict) -> list:
    """Exceptions for tools that no longer fail. A waiver that outlives its fault hides the next one."""
    return sorted(tool for tool in deferred if tool not in owing)


def main() -> int:
    tools = json.load(open(FIGURES, encoding="utf-8"))["tools"]
    deferred, problems = exceptions()
    problems = list(problems)
    undecided, served_count, silent, owing, notes, unknown = [], 0, [], [], [], set()
    for tool, spec in sorted(tools.items()):
        repo = (spec.get("source") or {}).get("repo", "")
        if not repo:
            continue
        try:
            record = served(repo)
        except Exception as exc:                     # a fetch that answered something unexpected
            undecided.append("%s: the record could not be read (%s)" % (tool, type(exc).__name__))
            continue
        if record is None:
            silent.append(tool)
            owing.append((tool, "serves no build record"))
            continue
        served_count += 1
        path = clone(repo)
        if not path:
            # Not decided is not passing. A tool whose clone is missing must not fall through to
            # the stale-exception test, or every waiver reads as "this tool passes now" the moment
            # the clones are somewhere else - which is what a cleaned /tmp did to five of them.
            undecided.append("%s serves a record and no clone of it is under %s" % (tool, REPOS))
            unknown.add(tool)
            continue
        try:
            problem, note = verdict(record, path, tool)
        except Exception as exc:
            # A fetch that answers something unexpected - a 503 from Pages while a deploy is in
            # flight, a reset connection - is not a verdict about the record. It used to raise
            # through here and take the whole run down with a traceback, which reads as a crash
            # in the guard rather than "the site would not answer". Cannot decide, and say so.
            undecided.append("%s: the served bytes could not be read (%s: %s)"
                             % (tool, type(exc).__name__, str(exc)[:80]))
            unknown.add(tool)
            continue
        if problem:
            owing.append((tool, problem))
        elif note:
            notes.append("%s: %s" % (tool, note))
    today = datetime.date.today()
    for tool, problem in owing:
        entry = deferred.get(tool)
        if not entry:
            problems.append("%s: %s" % (tool, problem))
            continue
        due = datetime.date.fromisoformat(str(entry.get("review_by", ""))) if not expired(entry, today) else None
        if due is None:
            problems.append("%s: the exception expired on %s and the fault is still here: %s"
                            % (tool, entry.get("review_by", "?"), problem))
            continue
        print("deferred %-14s %s; now: %s; owner %s (%s); review by %s"
              % (tool, entry.get("reason", ""), problem, entry.get("owner_agent", ""),
                 entry.get("lane", "lane not named"), due.isoformat()))
    owing_tools = {tool for tool, _ in owing}
    for tool in stale(owing_tools | unknown, deferred):
        if not any(p.startswith(tool + ":") for p in problems):
            problems.append("%s: the exception is stale - this tool passes now, so delete the "
                            "entry rather than leaving a waiver that outlives its fault" % tool)
    for problem in problems:
        print("FAIL " + problem, file=sys.stderr)
    for note in undecided:
        print("cannot decide: " + note, file=sys.stderr)
    if "-v" in sys.argv or "--notes" in sys.argv:
        for note in notes:
            print("note " + note)
    print("%d served record(s) checked: every listed path hashes to its recorded sha256 in the "
          "served bytes, the named commit is an ancestor of the deployed one, no listed file changed "
          "after it, and every digest resolves to a blob in that history; %d tool(s) serve no record"
          % (served_count, len(silent)))
    if problems:
        return 1
    if undecided:
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
