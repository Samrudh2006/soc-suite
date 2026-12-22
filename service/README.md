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

## Local query benchmark

`python -m scripts.benchmark_search` seeds a new local workspace with 150 cases (50 copies of each of the three public fixture reports, scanned by the real engines), measures warm queries through the application store, and deletes only that workspace. It refuses a database that is not on `127.0.0.1`. `docs-query-benchmark.json` holds one run from this development machine:

| Query | Rows | Cases | Groups | Server p50 | App p50 | App p95 |
| --- | --- | --- | --- | --- | --- | --- |
| `tool:phishscope AND text:"no SPF result"` | 50 | 50 | - | 28.4 ms | 30.0 ms | 30.7 ms |
| `tool:beaconhunter AND domain:*.sea AND NOT tool:loghawk` | 50 | 50 | - | 28.3 ms | 29.5 ms | 30.8 ms |
| `tool:loghawk AND kind:alert | stats count by rule` | 200 | 50 | 2 | 28.8 ms | 31.2 ms | 42.7 ms |
| `tool:beaconhunter AND domain:*.sea | stats count by host` | 50 | 50 | 1 | 29.2 ms | 28.6 ms | 32.6 ms |
| `kind:alert AND technique:T1110* | stats count by technique` | 150 | 50 | 1 | 28.5 ms | 29.0 ms | 30.7 ms |

Run conditions: local PostgreSQL 17.12, 700 indexed rows, 30 measured iterations after 3 warm-ups, single-vCPU sandbox. Server p50 is PostgreSQL's own execution time; app p50 is the pooled application call around it. These numbers exclude HTTP, authentication, Render cold start and network latency, and the corpus is three repeated public reports rather than a diverse analyst workload. 17 of the 18 supported fields carried values on this corpus; `dst` did not, because the fixture reports contain no destination address for the rows they produce. A row-to-row projection of this size is not a capacity test for a large production workspace.
