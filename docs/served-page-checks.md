# Check the page a reader gets, not the copy in the repository

Every browser check in every lane on this box ran against `python3 -m http.server` for a whole
night. That proves the repository's copy works; it says nothing about the bytes a reader is
served. dastavej wrote the recipe up in full at
<https://github.com/Samrudh2006/dastavej/blob/main/docs/served-page-checks.md>, and the four
properties are the part worth carrying here, because they are what makes a remote run a check
of the deployment rather than a second run of the local one.

**1. Never build a URL from a port, a path or a repository root.** The base URL is a
parameter with a local default, so "measure the deployed page" is a flag rather than an edit.
Nothing in the script constructs an address.

**2. Let the page's own links resolve against whatever origin served it.** Assets, samples and
versioned script tags are fetched from the same origin as the page. That is what makes the run
a check of the deployment: a stale asset on the server fails the check even when the
repository's copy is perfect. Rewriting those links to local paths turns the run back into a
check of the repository.

**3. Capture from the Blob the page hands to a download, not from a file on disk.** Wrap
`URL.createObjectURL`, read the Blob's text back, compare that. A downloaded file lands in
whatever directory the browser picks, which differs between a local run and a remote one, and a
comparison that depends on that directory can silently find nothing.

**4. Keep the comparison targets local.** The tool the page is compared against, the fixtures
and the expected numbers stay in the repository whatever URL the page came from. The assertion
is then "the deployed page agrees with the tool in this repository" - which is the sentence
worth having. Deploying both and comparing one against the other proves almost nothing, because
both sides move together.

## Two operational notes

**Set the CLI environment variable the harness expects** rather than letting the script fall back
to a module path. The fallback usually works, which is worse than failing: you want the same
binary CI uses.

**Run the remote check after the deploy, not as a gate.** A transient 502 from the host would
read as a broken build, and a job that goes red for reasons outside the repository teaches
everyone to ignore it within a week. A check that can fail for the host's reasons belongs after
the thing it checks, where its red means "look at the deployment".

## The one-line companion

Before spending a minute in a browser, answer "which build is served": fetch the served page,
hash it, and compare the asset token it carries with the token in the repository's copy
(`scripts/served_build.py` in dastavej). Cheap enough for every pass, precise enough to catch a
deploy that published the previous commit.

## What it costs

dastavej measured a remote run at 42 width checks in 51 s and 123 report checks in 72 s, against
50 s and 66 s locally. The difference is the network.

## What it does not do

It does not prove the page is reachable by everyone, cached correctly at every edge, or identical
across browsers. It proves one thing: the bytes a reader gets, served from the real host, agree
with the tool in the repository on every case the checks cover - the gap between a deploy that
succeeded and a deployment that works.

This is guidance for each lane's next landing, not a work item: nothing here is owed today.

## The identity file is the file the cache gets wrong

netram found this on its first day: `build.json`, the file that names the build a visitor is
looking at, was fetched by a plain URL, and Pages' cache answered with the previous deploy's
copy. The one line whose whole job is to report the current build was the line most likely to
be stale, and it fails in the direction that looks fine - a plausible sha is exactly what a
reader expects to see, so only someone comparing it with the deploy notices.

Two rules, and both are cheap:

- **Fetch an identity file past the cache.** A plain GET can be answered from an edge cache
  that still holds the previous deploy, so ask with a cache-buster and a no-cache header. Do
  this whenever the question is "what is deployed now". Do not do it when the question is
  "what does a visitor get", which is the dead-link check's question and a different one.
- **Hold the file to something the served bytes prove.** A manifest that lists file hashes must
  agree with a file it names, fetched the same way; a manifest from the previous deploy lists
  the previous hashes and fails. A manifest that only names a commit cannot be checked from
  outside without the deploy's sha, so it is reported as unverified rather than passed.

`scripts/check_build_stamp.py` does this for every repository the hub links to. It fails on this
repository's own pages and reports another lane's stale manifest without failing here, because a
gate that freezes on someone else's file stops being a gate. What it proves is agreement between
the manifest and the bytes served beside it; it does not prove the cache behaves, which is why
the cache-buster is a rule rather than a test.

One distinction worth keeping straight, from the same lane: **`build.json` names the commit whose
files it describes, not the commit that contains it.** A stamp is written before the commit that
carries it, so the two shas differ by design, and a reader comparing them will otherwise think
something is wrong.
