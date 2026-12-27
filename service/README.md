# SOC Case Queue

A separate analyst workspace for SOC Suite. The public LogHawk, BeaconHunter and PhishScope consoles keep running as before. Each uploaded file creates a case in the same private queue with the report from its analyzer.

## What the pilot does

- Sign in with an administrator-provisioned Supabase Auth account. Only members of a workspace see its data.
- PhishScope: upload one RFC 5322 `.eml`, up to 1 MiB. The service invokes the pinned Python CLI (`scan - --format json`) with live DNS off.
- LogHawk: upload one text log or XML export, up to 2 MiB. Use format detection or choose OpenSSH, syslog, access log, raw HTTP, Windows text/XML, auditd or HDFS CSV. The service uses the upstream engine, default rules and report serializers. Binary EVTX is not enabled.
- BeaconHunter: upload one uncompressed `.pcap` or `.pcapng`, up to 8 MiB. The service invokes the upstream Python CLI with the console's 45-point candidate cutoff and the pinned offline domain list. The engine controls flagged counts separately. Capture warnings stay in the case. None of the tools fetch intel or perform DNS lookups during an upload.
- Every case records the exact revision of its analyzer. No alternate scoring code is used here.
- Review cases, set the status, assign a workspace member, and see who changed what. Concurrent changes are checked by case revision. Download the report, current case and latest history as a `soc-ticket-v1` JSON attachment; nothing is sent to a ticketing service.

The original uploads are not saved. Log and packet inputs are staged in Linux shared memory for the parser and removed after the request. The analysis can contain email addresses, log evidence, IP addresses, DNS names, links and quoted text. Treat tickets and stored reports as sensitive. Only submit emails you are allowed to process. Links are rendered as text; attachments and email HTML are never served by the app. This is a small pilot with a 150-case cap per workspace and a 2 MiB engine-output cap per case. Administrators manage membership, retention and deletion; there is no public signup, self-serve invite or deletion UI. Exports show the latest 500 events and indicate when older events remain. Sign-in sessions last up to one hour and are not automatically renewed. A Render Free instance may be slow to start after idle.

## Query console

The workspace has a second view, **Query console**, for searching the cases and findings already stored in that workspace. It reads a projection of each case that the database builds from the analyzer report when the case is created; it never re-parses the original upload, and the raw log, email or packet bytes are not searchable.

Syntax: `field:value`, quoted phrases, `AND`, `OR`, `NOT`, parentheses, and `*`/`?` wildcards. Adjacent terms are AND; NOT binds first, then AND, then OR. One pipe adds a single aggregation: `| stats count by rule`, `by host` or `by technique`. Counts are rows, not unique cases, so a row that carries two hosts counts in both groups.

| Group | Fields |
| --- | --- |
| Case | `case` (ID), `title`, `tool`, `status`, `assignee` (name or ID), `kind` |
| Finding | `rule`, `host`, `src`, `dst`, `domain`, `technique`, `severity`, `score`, `verdict`, `category`, `entity`, `text` |

`kind` is `case`, `alert`, `incident`, `email_finding`, `beacon`, `session`, `dns_tunnel` or `capture_warning`. `rule` is the LogHawk rule ID, the PhishScope finding code, or the BeaconHunter detector name (`beacon`, `session`, `dns_tunnel`). `technique` comes from LogHawk alerts and incidents only, so PhishScope and BeaconHunter rows have no ATT&CK value. `host` is the LogHawk entity host, the PhishScope sender domain, or a BeaconHunter client or server address. Fields an analyzer did not report are absent, not empty: a query on them does not match those rows.

Queries are parsed into a bounded tree and compiled into fixed SQL templates. Every field name, workspace, and value reaches PostgreSQL as a bind parameter, so query text can never become SQL. The parser caps a query at 1024 characters, 80 tokens, 24 terms and 9 levels of nesting, rejects unknown fields and malformed pipes with HTTP 422, and escapes `%`, `_` and the escape character so a wildcard in a value stays a wildcard and never a pattern injection. Search reads through the same row-level security and workspace membership as the case queue.

Limits: the projection holds one case row plus at most 500 finding rows per case and records how many were left out; results return at most 100 rows or 100 groups with exact matched row and case counts. There is no raw-evidence search, time range, numeric comparison, arbitrary SQL, field extraction or multi-stage pipeline. Search reflects the current status and assignee of a case, not the values at upload time.

## Playbooks and closing a case

A case is not closed by setting its status. Closing it needs a disposition, a written reason of at least
40 characters, and every required step of its playbook recorded. The rule lives in the database
(`soc.case_close_guard`, migration `006_playbooks.sql`), so it holds for the console, for the API and for
anything that writes to `soc.cases` directly. The close and its reason are appended to the audit chain as
`case.closed`, beside `playbook.started` and one `playbook.step` per step.

Three playbooks ship as data in `soc_case/playbooks.py`, one per analyzer, built from the rules and finding
codes the engines actually emit:

| Playbook | Analyzer | Steps | Ends with |
| --- | --- | --- | --- |
| `phishing-triage` | PhishScope | sender, authentication, links, content, verdict, response | a decision and the response you would take |
| `beacon-triage` | BeaconHunter | scope, detector reasons, destination, verdict, response | a decision and the containment you would request |
| `brute-force-triage` | LogHawk | volume, whether anything succeeded, whether the source is expected, verdict, response | a decision and the response you would take |

Each step shows the analyst evidence taken from the stored engine report (never a re-parse of the upload),
and records what they wrote: a note of at least 15 characters, plus one of the offered answers on a decision
step. Starting a run copies the step list into `soc.playbook_runs`, so editing a playbook never rewrites a
case someone already worked. A required step cannot be skipped, a step another analyst recorded can only be
changed by them or a workspace owner, and a case carries one run.

| Route | What it does |
| --- | --- |
| `GET /api/playbooks` | the three definitions |
| `GET /api/cases/{id}/playbook` | the run, each step with what was recorded, progress, and what could be started |
| `POST /api/cases/{id}/playbook` | start a run; 422 if the playbook belongs to another analyzer or the case already has one |
| `POST /api/cases/{id}/playbook/steps` | record one step; the evidence is collected server-side |
| `PATCH /api/cases/{id}` | now also takes `disposition` (`true_positive`, `false_positive`, `benign`) and `close_reason` |

The BeaconHunter console's `benign` and `closed` marks end a case, so they carry a disposition too
(`benign` and `true_positive`, in `soc_case/console_api.py`) and keep the console's own reason, prefixed with
where it came from. A closing mark with no reason is refused.

## Dropping a run, and closing without pretending

Starting a playbook asks first, because a run is a commitment the case then carries: the panel names the playbook,
its step count, and the two ways out (close with a reason, or cancel the run).

A run can be cancelled. Cancelling needs a note of at least 15 characters, records who did it and when, names the
first required step that had nothing recorded against it, and appends `playbook.canceled` to the audit chain. The
run row stays: nothing is deleted, so a reader sees that a playbook was started and dropped rather than being
shown a case that looks untouched.

Closing no longer requires every required step to be done. It requires what it always required - a disposition and
a reason of at least 40 characters - and the close entry now carries the state of the work at that moment:

| Field | What it holds |
| --- | --- |
| `open_steps` | the required steps with nothing recorded against them at close time |
| `playbook_canceled` | whether the run had been cancelled |

The rule behind that: a case must never be closable only by writing notes the analyst does not mean. An unfinished
run is information for the close record, not a wall in front of it, and a dropped run is a fact about the work
rather than a hole in it. The database still refuses a close with no disposition, a close with a reason shorter
than 40 characters, and a second cancellation of the same run.

## Workflow metrics

The queue can say how fast it is worked, and it says it from the audit chain rather than from a
counter, so every figure can be recomputed from the entries that produced it:

| Figure | What it measures | Chain entries it reads |
| --- | --- | --- |
| Time to first action (MTTA) | case open to the first thing an analyst did on it | `case.created`, then the first entry for that case |
| Time to close | case open to its first close | `case.created`, then the first `case.closed` |
| Open case age | how long the cases still open have been open | `case.created` to now, for cases whose latest status is not closed |
| Reopened after closing | closed cases that were reopened afterwards | `case.updated` with `status_from` closed |

`soc.workflow_metrics(workspace)` returns the four with their sample sizes and the rule below;
`soc.workflow_case_times(workspace)` returns the per-case rows behind them, which is what makes a
median checkable by hand. Both are `security invoker`, so they read through the same row-level
security as the queue, and a workspace you are not a member of returns nothing. A playbook step
entry carries the run and not the case, so the run resolves to its case in one place, in SQL: a
recorded step counts as working the case even when nobody changed its status.

**A small sample is withheld, not printed.** A median is reported only when it rests on at least
5 cases, and a reopen rate only on at least 10 closed ones. Below that the field is null, the state
says `small_sample`, and the count travels with it; the page shows the card with the figure withheld
and the sample size stated. `none` means there is nothing in that scope yet, and `waiting` means
ingested alerts exist but none has been picked up. The thresholds live in the function's answer, so
the page cannot disagree with the database about them.

MTTA covers cases that arrived by ingest. An uploaded case is opened by the analyst who is already
working it, so its wait is zero by construction and would pull the median down.

The population is the cases that exist now. A deleted case leaves the queue and leaves these
figures with it, while its entries stay in the chain.

Route: `GET /api/workspaces/{id}/metrics`. The view is the **Workflow** tab, and it prints the
same table of sources beside the numbers so a reader does not have to take the derivation on trust.
Migration `013_workflow_metrics.sql` adds both functions and is additive: it creates no table and
touches no row.

## Entities and the timeline

Every case indexes the entities its report names: hosts, users, IP addresses, domains and mailboxes.
Migration `007_entities.sql` builds one row per piece of evidence, and the row keeps four things: the time the
evidence happened, the engine's own raw time beside it, which clock that time came from, and the reference to the
finding it came from (`alerts:3`, `dns_tunnels:0`, `email`, `urls:12`).

The time basis is never guessed:

| Analyzer | Basis | Raw time kept |
| --- | --- | --- |
| LogHawk | `log time` | the alert's `ts` as the log wrote it |
| BeaconHunter | `capture time` | the epoch `first_seen` |
| PhishScope | `mail header date` | the header's `Date` string |

A mail header date is read with the offset it carries. When the header carries no offset the wall clock is kept and
the row says `mail header date without timezone`, so a reader sees that the zone was not known instead of being told
a timezone the header never had. An unreadable date says so too.

`GET /api/workspaces/{id}/entities` lists the entities with how many findings name each, how many cases, which
analyzers and when it was last seen. `GET /api/workspaces/{id}/entities/{kind}/{value}` returns every finding that
names one entity, ordered by the evidence time, with the raw time and the basis on each row, and a `meta` block with
the finding count, the case count, the workspace's case count and the date range. The page prints that scope above
the timeline, because a timeline built from the cases someone happened to upload is not a picture of the estate.

## One entity, one timeline

The Entities tab answers one question: everything this workspace holds about one host, user,
address, domain or mailbox, in the order it happened.

Two kinds of row share the axis, and each says which it is:

| Entry | Where it comes from | What it carries |
| --- | --- | --- |
| `evidence` | the engine reports stored in the cases that name the entity | the engine, the finding it came from, the time it happened, the engine's own raw time and which clock that time came from |
| `workflow` | the audit chain of those same cases | case opened, status change, reopen, close with its disposition, playbook started, step recorded, run cancelled, and who did it |

The join is the point. A case event is recorded against a case, not an entity, so it reaches
the timeline only through the cases that name the entity, and it is labelled as workflow
rather than presented as something an engine observed. A reader sees the work that surrounded
the evidence, and the case each row belongs to.

`soc.entity_timeline(workspace, kind, value, from, to, source)` returns both kinds in one
order: by the time of the row, with rows whose time could not be read last. `from`/`to` bound
that time and `source` keeps one source (`loghawk`, `beaconhunter`, `phishscope` or
`workflow`). The route is `GET /api/workspaces/{id}/entities/{kind}/{value}` with optional
`start`, `end` and `source`; an empty window is a 200 with no rows, and only an entity that no
case names at all is a 404.

Two refusals worth stating:

- A row whose time could not be read (an unreadable mail date) keeps a null time, sorts last,
  and is counted in `meta.unplaced`. A time window drops it, because a row that cannot be
  placed cannot be said to fall inside a window, and the count still says how many were dropped.
- The counts on the page are computed from the rows the page received, not by a second query,
  so `evidence + workflow` always equals the number of rows listed.

What this is not: there is no live telemetry. The timeline is what sits inside cases someone
uploaded or an engine posted, so an entity no case mentions has an empty timeline, and a gap
means nothing was uploaded rather than nothing happened. Entities join across engines only by
the string itself, case-insensitively, within a kind; there is no asset model that says this
address is that host.

## Outside sources

An address or a domain is rarely interesting on its own. The timeline answers what this workspace saw; the
outside sources answer who the name or the address belongs to and what is known about it, from services that
publish that answer for free.

On an entity's page, **Check outside sources** asks every source that applies to that kind:

| Source | Key | What it answers | Variable |
| --- | --- | --- | --- |
| RDAP | none | who registered the domain or holds the address range, when it was registered, the registrar's handle, the nameservers | - |
| DNS | none | for a domain, the addresses it points at right now (A and AAAA); for an address, its reverse record (PTR) | - |
| VirusTotal | required | the vendor's own reputation record for the domain, address or URL | `VT_API_KEY` |
| AbuseIPDB | required | abuse reports against an address | `ABUSEIPDB_API_KEY` |
| URLhaus | required | whether a URL is a known malware distribution URL | `URLHAUS_API_KEY` |

The first two need nothing and are called for real. The three vendors need a key the operator may not have, and
when there is no key they answer `no_key` with the name of the variable that would turn them on. The page prints
that sentence - *needs a key: set VT_API_KEY and this source answers on the next lookup* - and never a sample
answer, because a fabricated vendor response is worse than a missing one: it looks like evidence.

Every answer carries its own state, so a reader can tell "nothing found" from "not asked":

| State | Means | Cached? |
| --- | --- | --- |
| `ok` | the source answered, and `body` holds its answer | yes, 24h |
| `not_found` | the source answered that it has no record of this value | yes, 24h |
| `no_key` | no credential is configured; `body.variable` names the environment variable | never |
| `not_applicable` | this source does not answer for this kind of value | never |
| `rate_limited` | the account's quota refused this request; `body.reason` says which quota | never |
| `error` | the source did not answer, or answered something unusable; `body.reason` says what happened | never |

Those four are statements about this service, this account or the moment rather than about the value, so none of
them is cached: the answer would change the moment the credential arrived or the account's minute rolled over, and a
cached copy would keep saying the wrong thing for a day. A `no_key` row reads *not asked: no key* rather than
*asked just now*, because nothing was asked.

Each number a vendor answers with carries the count it is out of, and a rate whose sample cannot support it is
dropped rather than printed. VirusTotal's row leads with the engines that answered - *0 of 92 engines flagged it,
56 harmless, 36 undetected* - because "0 malicious" alone reads clean even when most engines said nothing.
AbuseIPDB's confidence score is a rate over the reports behind it, so the answer only carries it at five reports
or more; below that the score is removed and the row says how many reports exist and over what window
(*confidence withheld: 2 reports are below the 5 a rate needs*), and with none at all it says *no abuse reports
against this address in the last 90 days* rather than printing 0%. A line above the answers counts them by state - *5 sources for this entity: 4 answered,
1 with no record of it* - so a reader sees at a glance which sources are live on this deployment and which are
waiting on a key.

Applicability is settled before the credential is looked for, because the answer would be the same either way.
AbuseIPDB answers addresses, so a domain is resolved first and the row names the address it actually checked
(`checked 150.171.110.103, the address contentdelivery.mashreqbank.com resolves to`); a name that does not
resolve says so instead of erroring. RDAP and DNS do not answer for URLs. URLhaus answers hosts as well as URLs,
so a domain or an address is asked about as a host (`POST /v1/host/`, which is the only method abuse.ch accepts).

What each vendor's answer is read for:

| Source | Fields kept |
| --- | --- |
| VirusTotal | `last_analysis_stats` (malicious, suspicious, harmless, undetected), reputation, categories, last analysis date, AS owner and country for an address, registrar for a name, and a link to the vendor's own page |
| AbuseIPDB | abuse confidence score, report and reporter counts, country, usage type, ISP, last report, the address checked, and a link |
| URLhaus | how many URLs abuse.ch has recorded for the host, how many are still online, the threat label, tags, the date added, blacklist entries, and a link to the record |

The vendors publish limits, and the panel states them rather than hiding them. VirusTotal Community is 4 requests
per minute and 500 a day, so clicking five entities in a row will produce a `rate_limited` row that says so and
is not cached; AbuseIPDB and abuse.ch are treated the same way, with abuse.ch's fair-use notice (throttling for
up to 72 hours after unusual volume) quoted in its row when it throttles.

`POST /api/workspaces/{id}/intel` takes `{"kind": "ip" | "domain" | "url", "value": "..."}` and returns one
result per source. An answer is cached for 24 hours in `soc.intel_cache`, per workspace and per value, and the
result says whether it came from the cache and how old it is; `{"refresh": true}` asks the sources again. The
cache is not just a speed measure: RDAP registries and the vendors rate-limit, so a page that asked on every
render would get itself blocked. The lookup is written to the audit chain as `intel.lookup` with the value, the
kind and the sources asked, so an analyst can see later who asked what about which indicator.

Every request goes through the same SSRF guard the link checker uses (`soc_case/netguard.py`): the host is
resolved and checked against the private, loopback, link-local and metadata ranges before the request is sent,
and each redirect hop is re-checked. A value cannot point this service at an internal address. The intel calls
get a 15-second budget rather than the link checker's five, because RDAP is two hops (rdap.org, then the
registry it redirects to) and a cold TLS handshake on each was enough to time out under load.

Two things about the registration lookup are worth knowing, because both were found by running it rather
than by reading about it.

A registration belongs to the registered name, not to the subdomain an analyst happens to be looking at. RDAP
answers `404` for `contentdelivery.mashreqbank.com`, because no one registered that name; `mashreqbank.com` is
what exists. The lookup therefore asks the parent name and the page says which name it asked (`registration of
mashreqbank.com`), so the reader sees whose registration they are reading. It will not slide one level too far:
a multi-label public suffix is never treated as a registered name, so a lookup for `xyz.co.in` answers with
`xyz.co.in` or with nothing, and never with the registration of `co.in`, which is a different party and would be
a wrong answer that reads like a right one. The list of multi-label suffixes lives in `soc_case/intel.py` beside
the rule.

RDAP is two hops: `rdap.org`, then the registry it redirects to. On the link checker's five-second budget that
was enough to time out under load, and a timeout there reads like a dead source rather than a slow one. Intel
lookups get 15 seconds, and a timeout says `did not answer within 15s` instead of the link checker's `could not
be fetched`.

A `no_key` answer is a statement about this service's configuration, not about the value, so it is never written
to the cache and never read from it: the moment an operator sets the variable, the next lookup goes and asks. The
page also has **Ask again**, which ignores the cache for one lookup, because a 24-hour-old reputation answer is
worth re-asking on purpose.

The service does not turn an outside answer into a verdict. Nothing is scored, nothing is closed and no field on
a case is written from a lookup: the analyst reads the answer and records their own conclusion in the case, which
is the only thing that carries their name.

## Deploy on free tiers

1. In a dedicated Supabase Free project, turn off the database Data API and self-serve Auth signups. Keep Auth email/password sign-in enabled for administrator-provisioned accounts. Apply `sql/001_case_queue.sql`, then `sql/002_query_console.sql`, once each as database owner, in that order. The second migration is additive: it creates the projection table and its trigger, backfills existing cases, and leaves the queue, history and exports unchanged. A case that was stored before the migration is indexed by the backfill; later cases are indexed by the trigger in the same transaction that creates them.
2. Create a separate PostgreSQL login `soc_app` with `INHERIT`, a small connection limit and only membership in `soc_runtime`. Set its own strong password securely, e.g. via `psql`'s `\password soc_app`; do not paste it into saved SQL query history. Never run the service on the owner role or with a Supabase service role key.
3. Use a Render **Free** Docker Web Service with root `service`, Dockerfile `./Dockerfile`, health check `/healthz` and the environment below. `/healthz` is liveness only; run the workflow to verify database and auth readiness. Leave other Render services and GitHub Pages unchanged.

| Environment | Value |
| --- | --- |
| `SUPABASE_URL` | Project HTTPS URL from the project dashboard |
| `SUPABASE_PUBLISHABLE_KEY` | The client-side publishable `sb_publishable_…` key |
| `SOC_DATABASE_DSN` | `host=<session pooler host> port=5432 dbname=postgres user=soc_app.<project ref> sslmode=verify-full sslrootcert=/app/certs/supabase-prod-ca-2021.crt connect_timeout=7` |
| `SOC_DATABASE_PASSWORD` | Restricted `soc_app` password, stored as a secret |
| `APP_ORIGIN` | Optional exact HTTPS origin, required off Render or when using a custom domain instead of `RENDER_EXTERNAL_URL` |

This deployment: project ref `huexxbryssclumhdthad`, region `ap-northeast-1`, session pooler host `aws-1-ap-northeast-1.pooler.supabase.com` port 5432; the owner connects as `postgres.<project ref>` and the service as `soc_app.<project ref>`.

`certs/supabase-prod-ca-2021.crt` is the public Supabase database CA linked in Database Settings. If the database CA rotates, replace it with the current official download and verify the connection with `sslmode=verify-full`. Do not disable certificate verification.

## Provision analysts

Create the user in Supabase Auth using their authorized login email. Create a workspace and add the Auth user UUID through a database administration connection:

```sql
insert into soc.workspaces (name) values ('Analyst team') returning id;
insert into soc.members (workspace_id, user_id, name)
values ('<workspace UUID>', '<auth user UUID>', '<display name>');
```

Use the same workspace ID for team members. Add or remove access at the database membership layer. Cases link to their author and assignee, so an administrator must preserve or explicitly handle these records before removing a referenced membership.

## API and tests

The same-origin UI uses a secure, HTTP-only session cookie. An authenticated API client can send a Supabase Auth bearer token; mutations require the configured `Origin` header. Case creation: `POST /api/workspaces/{uuid}/cases/{tool}` with `tool` of `phishscope`, `loghawk`, or `beaconhunter`. Send raw file bytes, `Content-Type: message/rfc822` for PhishScope or `application/octet-stream` for the others. LogHawk accepts optional `?format=sshd` (or another supported format); default is `auto`. An optional URL-encoded `X-Upload-Name` label affects the case title for logs and captures only. Queue: `GET /api/workspaces/{uuid}/cases`. Detail, edit and export: `GET` and `PATCH /api/cases/{uuid}`, and `GET /api/cases/{uuid}/ticket`. An edit includes the current integer `revision`, `status`, and nullable `assignee_id`.

Use a disposable local PostgreSQL database with `auth.users (id uuid primary key)` and both migrations applied. Create a test login inheriting `soc_runtime`. Run `python -m pytest` with `SOC_TEST_OWNER_DSN` and `SOC_TEST_RUNTIME_DSN` pointing to localhost. Set these fixture paths to run the engine and workflow tests:

- `PHISHSCOPE_PUBLIC_FIXTURE`: `tests/fixtures/signals/ham-dmarc_fail.eml` in the pinned PhishScope checkout.
- `LOGHAWK_PUBLIC_FIXTURE`: `samples/openssh-sample.txt` in the pinned LogHawk checkout.
- `BEACONHUNTER_PUBLIC_FIXTURE`: the [public Elastic test capture](https://github.com/elastic/examples/blob/master/Security%20Analytics/dns_tunnel_detection/dns-tunnel-iodine.pcap), SHA-256 `91fd221e07107507c8327a9d9487cd7f7531a1fd87cf543b1a76160ff0609b7b`.
- `SOC_BEACON_POPULAR_PATH`: `data/popular-domains-top100k.csv` from the pinned BeaconHunter checkout. The Docker build fetches this non-secret CSV at build time, pins its SHA-256 and stores it in the image.

Tests compare each engine report against the upstream CLI, use real PostgreSQL case/history transactions and check cross-workspace isolation, and cover the query console: the parser rejects malformed grammar, hostile text stays a bound literal, a query cannot cross into another workspace, and aggregation returns the expected rule, host and ATT&CK counts from the three public fixtures. Only Supabase Auth HTTP responses are test doubles in these local tests. The project does not seed production examples or display simulated findings.

Search endpoint: `POST /api/workspaces/{uuid}/search` with `{"query": "tool:loghawk AND kind:alert | stats count by rule"}`. It returns the mode, matched row and case counts, the projection's omitted-row count, and either `rows` or `groups`; an empty query returns every indexed row in the workspace.

## Database schema and migrations

Two migrations build the store; both are additive and are applied in order as database owner.

| Table | Holds | Indexes |
| --- | --- | --- |
| `soc.workspaces`, `soc.members` | Tenants and the analyst accounts allowed in each | primary keys, membership lookup |
| `soc.cases` | One row per analyzer run: tool, engine revision, title, status, assignee, revision counter and the full analyzer report in `findings` (JSONB) | `(workspace_id, created_at desc, id desc)` for the queue |
| `soc.case_events` | Analyst actions: who created a case and who changed status or assignee, with before and after values | `(case_id, id desc)` |
| `soc.query_rows` | The searchable projection of each report: one row per case plus up to 500 finding rows, built by a trigger in the same transaction as the insert | primary key `(case_id, ordinal)` and `(workspace_id, case_id)` |

Everything lives in PostgreSQL, so a case, its history and its search rows survive a restart or redeploy; nothing is held in process memory. Row-level security on every table restricts reads to members of the workspace, and the service runs as a restricted login that cannot write the projection directly.

## Local query benchmark

`python -m scripts.benchmark_search` seeds local workspaces, measures warm queries through the application store, and deletes only the workspaces it created. It refuses a database that is not on `127.0.0.1`. `docs-query-benchmark.json` holds one run on local PostgreSQL 17.12, with 30 measured iterations per query after 3 warm-ups.

**150 cases, 700 search rows, every row built by the insert trigger from a real analyzer report**

| Query | Rows | Cases | Groups | Server p50 | App p50 | App p95 |
| --- | --- | --- | --- | --- | --- | --- |
| `tool:phishscope AND text:"no SPF result"` | 50 | 50 | - | 29.6 ms | 32.1 ms | 38.9 ms |
| `tool:beaconhunter AND domain:*.sea AND NOT tool:loghawk` | 50 | 50 | - | 33.9 ms | 32.2 ms | 37.0 ms |
| `tool:loghawk AND kind:alert | stats count by rule` | 200 | 50 | 2 | 30.9 ms | 33.3 ms | 37.9 ms |
| `tool:beaconhunter AND domain:*.sea | stats count by host` | 50 | 50 | 1 | 28.0 ms | 30.0 ms | 37.6 ms |
| `kind:alert AND technique:T1110* | stats count by technique` | 150 | 50 | 1 | 32.5 ms | 32.5 ms | 40.8 ms |

**Larger table: 1,500 cases across 10 workspaces, 9,681 search rows, one workspace measured**

| Query | App p50 | App p95 | Server p50 |
| --- | --- | --- | --- |
| phrase | 22.6 ms | 31.4 ms | 25.9 ms |
| wildcard and Boolean | 21.9 ms | 24.1 ms | 21.4 ms |
| `stats count by rule` | 24.4 ms | 30.7 ms | 26.0 ms |
| `stats count by host` | 20.7 ms | 24.9 ms | 21.0 ms |
| `stats count by technique` | 21.5 ms | 23.6 ms | 20.7 ms |

Server p50 is PostgreSQL's own execution time from `EXPLAIN ANALYZE`; app p50 is the pooled application call around it. Both exclude HTTP, authentication, Render cold start and network latency. The corpus is three repeated public reports rather than a diverse analyst workload, and the 1,500-case table copies the same reports (its search rows are copied set-wise), so it measures query latency at that row count, not ingest cost. 17 of the 18 supported fields carried values on this corpus; `dst` did not, because these reports contain no destination address.

The first version joined `soc.query_rows` to `soc.cases` directly, and the planner, working from estimates taken before a bulk insert, rescanned the case index once per row: 700 rows took 526 ms. Measuring that plan is what changed the SQL. The join now uses a `LIMIT 1` lateral lookup, so every case is a primary-key hit regardless of statistics, and the same query runs in 22-28 ms.

## Hardening

- Every route except `/`, `/healthz`, the static files and `/api/sign-in` requires a verified Supabase Auth token or session cookie, and the token is checked against Supabase Auth on each request rather than trusted from the cookie alone.
- Mutations must carry the exact `APP_ORIGIN`; anything else gets 403 before the handler runs.
- Bodies are capped (4 KiB for JSON, 1-8 MiB for uploads, 12-second read deadline) and validated with Pydantic; a bad field is a 422 with a message, never a stack trace.
- Rate limits per client and route class in this instance: 10 sign-in attempts, 40 searches, 8 uploads and 240 reads per minute. A refusal is a 429 with `Retry-After`. The limits are per process, so a restart or a second instance resets them.
- Database and pool failures return a structured 503; any other unhandled error returns `{"detail": "The request could not be completed."}` with no traceback. Every response carries `Server-Timing: app;dur=<ms>`, which splits app time from network time.

## Security engineering

Four guards, each with a test that fails without it, plus a lab that plants the flaw so you can watch the guard catch it.

### Roles

| Role | Read a case | Create a case | Change status or assignee | Manage members |
| --- | --- | --- | --- | --- |
| `viewer` | yes | no | no | no |
| `analyst` | yes | yes | yes | no |
| `owner` | yes | yes | yes | yes |

Roles live in `soc.members.role`. The database decides, not the app: `soc.can_write()` gates the insert and update policies on `soc.cases`, so a viewer's write is refused inside PostgreSQL even if the HTTP layer were bypassed. `soc.can_admin()` gates membership changes. A lower role in one workspace has no standing in another, because every policy is keyed on the workspace and the transaction's verified actor.

### Idempotent writes

`POST /api/workspaces/{id}/cases/{tool}` and `PATCH /api/cases/{id}` accept an `Idempotency-Key` header. The first request stores its status and body against the key in `soc.idempotency`; a retry with the same key and the same body replays that stored response instead of doing the work again. The same key with a different body is a 409. `PATCH` also needs `X-Workspace`, since a case id alone does not name the key space. The test sends the same upload twice and counts the case rows: one.

### Hash-chained audit log

Every case insert and every status or assignee change appends to `soc.audit_chain` from a database trigger, so no application path can skip it. Each entry carries `prev_hash` and `hash`, where the hash covers the previous hash, the workspace, the entry position, the action and the payload, with a per-workspace advisory lock so two writers cannot fork the chain. `GET /api/workspaces/{id}/audit` lists entries newest first; `GET /api/workspaces/{id}/audit/verify` recomputes the whole chain and returns `{ok, checked, first_bad_seq, reason}`. The test tampers with a stored entry as the database owner and asserts the verifier reports that exact entry and the reason.

### SSRF guard

`service/soc_case/netguard.py` backs `POST /api/workspaces/{id}/linkcheck`. It accepts only `http` and `https`, only ports 80, 443, 8080 and 8443, refuses credentials in the URL and local host names, resolves the name and refuses the request if any answer is loopback, link-local (which covers `169.254.169.254`), private, multicast, reserved, unspecified, or an IPv4 address mapped into IPv6. Redirects are followed by hand, up to three hops, with every hop re-validated, so a public host cannot bounce the request into the metadata service. Bodies are capped at 64 KiB and each request at five seconds. Tests cover each address class, the scheme, credential, host and port checks, and a redirect into link-local.

### The lab

`python -m scripts.security_lab` runs against a disposable local database. Each scenario plants a known flaw, runs the same attack, and shows the result with the flaw in place and after it is removed: a permissive row-level policy that leaks another tenant's case, a tampered audit entry, a deleted idempotency key that turns one retry into two cases, and the address check disabled so a metadata target is allowed. It prints a table, writes an HTML report, and exits non-zero if any guard fails when it should hold. It refuses any database that is not on `127.0.0.1`.

## Detector language

The JSON detector language from the BeaconHunter lane (`beaconhunter/detector.py`, commit `b94096c`) is vendored unchanged as `service/soc_case/detectors.py`, so there is one implementation rather than two. The service exposes it over stored cases:

- `POST /api/workspaces/{id}/detectors/validate` with `{"spec": {...}}` returns `{valid, problems, fields, operators}`. A bad spec is a 200 with the problems listed, because an author needs the reasons, not a status code.
- `POST /api/cases/{id}/detectors/run` with `{"spec": {...}}` evaluates the spec over that case's stored rows and returns `{detector, severity, rows_evaluated, matches, hits}`. A spec that fails validation is a 422 with the engine's own message; a case that is not a BeaconHunter capture is a 422; another workspace's case is a 404.

Both routes go through the same session, workspace membership and row-level security as every other route, so a detector author can only run rules over cases they can already read.

## The BeaconHunter console on this origin

`GET /console` serves the BeaconHunter console from this service, vendored unchanged from `beaconhunter/web` at `b94096c` (`soc_case/static/console/PROVENANCE.txt` records it). The page is same-origin, so its case panel calls `/api/cases` on the host that served it, with the session cookie the user already has. No token is embedded in the page and no CORS exception exists.

There are two backends for that panel, and the page says which one it is talking to (`store` in every response):

| Mode | Case store | Auth | What it is for |
| --- | --- | --- | --- |
| `beaconhunter serve` | `cases.json` on disk | none | offline demo, no account, no server |
| this service, `/console` | PostgreSQL | session, workspace, RLS, audit chain | shared backend |

### State mapping

The console's five states and the service's three statuses meet in `soc_case/console_api.py`, and nowhere else:

| Console | Service status | Audit marker |
| --- | --- | --- |
| `new` | `open` | - |
| `triaged` | `in_review` | - |
| `escalated` | `in_review` | `case.escalated` |
| `benign` | `closed` | `case.benign` |
| `closed` | `closed` | - |

Reading back, a case's console state comes from its status plus the newest marker, so an escalation does not quietly become an ordinary triage and a benign dismissal does not become an ordinary close. An unknown state is a 422 with the console's own vocabulary in the message, and the same console key never opens a second case.

### The console's capture corpus

The console's left rail lists 18 public captures and fetches each analysis. The service serves that corpus from its own origin, without an account, because the rail is public data and a visitor who has not signed in must still be able to load the sample:

| route | serves |
| --- | --- |
| `GET /api/index.json` | the capture index (18 entries: id, family, packets, scores) |
| `GET /api/eval.json` | the measured detection numbers the console's stats strip shows |
| `GET /api/capture/{id}` | one pre-analysed capture, `[a-z0-9][a-z0-9.-]{0,80}` only |
| `GET /console/captures/dns-tunnel-iodine.pcap` | the sample the "Load sample capture" button parses in the tab |
| `GET /console/beaconhunter.zip` | the engine bundle the in-tab worker unpacks into Pyodide |

The stats strip and the rail both come from these two JSON routes: the vendored `app.js` reads `eval.combined` before it draws the rail, so a 404 JSON error body there stops the rail from rendering. That is why `eval.json` ships with the corpus.

These are the same files the standalone static build ships, copied unchanged from the BeaconHunter lane's `results/` at `b94096c`; `soc_case/static/console/corpus/PROVENANCE.txt` records each publisher and licence (17 malware-traffic-analysis.net captures, 1 Elastic capture under Apache 2.0). Nothing from a workspace is ever served here, and the case API on the same origin stays behind the session cookie: `/api/index.json` is public, `/api/cases` is 401 without one.

`install()` is deliberately not exposed here: writing a detector into a repository needs a repo write credential, and this service has none and should not get one.
