"""Say, on the run summary, why the hub did not publish and what is still live.

A frozen publish that looks like a broken workflow is how the next person spends
an hour on the wrong thing. When the gate stops a deploy this writes three
things into the run summary: which check failed, the lines that check printed
about it, and the deployment the reader is actually getting instead.

Runs in CI only, where the token and the run id exist. The markdown is built by
summarise() so a test can check it without the network.
"""

from __future__ import annotations

import io
import json
import os
import re
import sys
import urllib.error
import urllib.request
import zipfile

API = "https://api.github.com"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def fetch_log(url: str, token: str) -> bytes:
    """The job's log, fetched the way GitHub actually serves it.

    The API answers with a redirect to a signed blob URL, and that URL rejects a
    request that still carries the API token: urllib keeps the Authorization
    header across a redirect, curl does not, so the first version of this read a
    401 and printed an empty block under every failed check. The redirect is
    followed by hand and the token is not sent to the blob.
    """
    request = urllib.request.Request(url, headers={
        "Authorization": "Bearer " + token,
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    })
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(request, timeout=30) as response:
            return response.read()
    except urllib.error.HTTPError as exc:
        location = exc.headers.get("Location") if exc.headers else None
        if not location:
            raise
    with urllib.request.urlopen(location, timeout=60) as response:
        return response.read()


def get(url: str, token: str, raw: bool = False):
    request = urllib.request.Request(url, headers={
        "Authorization": "Bearer " + token,
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    })
    with urllib.request.urlopen(request, timeout=30) as response:
        data = response.read()
    return data if raw else json.loads(data)


def failed_steps(jobs: dict) -> list[tuple[str, str, int]]:
    out = []
    for job in jobs.get("jobs", []):
        for step in job.get("steps", []):
            if step.get("conclusion") == "failure":
                out.append((job.get("name", "?"), step.get("name", "?"), job.get("id", 0)))
    return out


def failing_lines(log_bytes: bytes, limit: int = 12) -> list[str]:
    """The last thing the failing step printed, from the job's own log.

    GitHub answers this endpoint with a zip for a whole-run log and with plain
    text for a single job, so both shapes are read here. A summary that says
    which check failed but not what it printed is the half of the job that
    leaves the next person guessing.
    """
    try:
        archive = zipfile.ZipFile(io.BytesIO(log_bytes))
    except zipfile.BadZipFile:
        text = log_bytes.decode("utf-8", "replace")
    else:
        text = ""
        for name in archive.namelist():
            text += archive.read(name).decode("utf-8", "replace")
    lines = [re.sub(r"^\d{4}-\d\d-\d\dT[\d:.]+Z ", "", line).rstrip()
             for line in text.splitlines()]
    # The runner ends a failed step with an ##[error] line; the useful output is
    # everything just above the last one.
    for index in range(len(lines) - 1, -1, -1):
        if lines[index].startswith("##[error]"):
            tail = [l for l in lines[max(0, index - limit):index] if l.strip()]
            return [l for l in tail if not l.startswith("##[group]")][-limit:]
    return [l for l in lines if l.strip()][-limit:]


def last_deploy(repo: str, token: str) -> str:
    try:
        deployments = get("%s/repos/%s/deployments?environment=github-pages&per_page=1"
                           % (API, repo), token)
        if not deployments:
            return "no github-pages deployment is on record yet"
        newest = deployments[0]
        status = get("%s/repos/%s/deployments/%s/statuses?per_page=1"
                     % (API, repo, newest["id"]), token)
        state = status[0]["state"] if status else "unknown"
        return "the reader is still getting `%s` from %s (deployment state: %s)" % (
            newest.get("sha", "?")[:7], newest.get("created_at", "an earlier push"), state)
    except (urllib.error.URLError, KeyError, ValueError) as exc:
        return "could not read the last deployment (%s)" % exc


def summarise(sha: str, failures: list[tuple[str, str, int]], details: dict[int, list[str]],
              deploy: str) -> str:
    lines = ["## Publish blocked", "",
             "The hub was **not** deployed for `%s`. The checks below failed, so the pages "
             "still serve the last good deploy: %s." % (sha[:7], deploy), "",
             "### What failed", ""]
    if not failures:
        lines.append("- the check job failed without naming a step")
    for job, step, job_id in failures:
        lines.append("- `%s` :: **%s**" % (job, step))
        tail = details.get(job_id) or []
        if tail:
            lines += ["", "  ```", ] + ["  " + l for l in tail] + ["  ```", ""]
    lines += ["", "A red unit test does not block publishing; a page serving a number its "
                  "source no longer has does. If this stays blocked for more than an hour, "
                  "say so rather than letting it sit.", ""]
    return "\n".join(lines)


def main() -> int:
    # Read as questions, not as assertions. These three used to be os.environ[...], so a run
    # without a token died on a bare KeyError - exit 1, a traceback, and no statement about what
    # was not done. Measured 2026-12-31: `env -u GITHUB_TOKEN python3 scripts/report_blocked_publish.py`
    # printed KeyError and exited 1. "Cannot decide" is exit 3, and the message names what is
    # missing rather than counting it.
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    repo = os.environ.get("GITHUB_REPOSITORY")
    run_id = os.environ.get("GITHUB_RUN_ID")
    missing = [name for name, value in (("GITHUB_TOKEN", token), ("GITHUB_REPOSITORY", repo),
                                        ("GITHUB_RUN_ID", run_id)) if not value]
    if missing:
        print("REFUSED: %s not set, so this run's blocked-publish report cannot be built and "
              "nothing was filed." % " and ".join(missing), file=sys.stderr)
        return 3
    sha = os.environ.get("GITHUB_SHA", "")
    jobs = get("%s/repos/%s/actions/runs/%s/jobs?per_page=100" % (API, repo, run_id), token)
    failures = failed_steps(jobs)
    details = {}
    for job, _step, job_id in failures:
        if job_id in details:
            continue
        try:
            details[job_id] = failing_lines(
                fetch_log("%s/repos/%s/actions/jobs/%s/logs" % (API, repo, job_id), token))
        except (urllib.error.URLError, OSError):
            details[job_id] = []
    text = summarise(sha, failures, details, last_deploy(repo, token))
    print(text)
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(text + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
