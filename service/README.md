# SOC Case Queue

A separate analyst workspace for SOC Suite. The public LogHawk, BeaconHunter and PhishScope consoles keep running as before. This service accepts `.eml` only. Log and packet-capture uploads are not enabled yet.

## What the pilot does

- Sign in with an administrator-provisioned Supabase Auth account. Only members of a workspace see its data.
- Upload a single RFC 5322 `.eml` file, up to 1 MiB. The server invokes the pinned PhishScope Python CLI (`scan - --format json`) without live DNS. It records the exact engine revision with the report. No alternate scoring code is used here.
- Review cases, set the status, assign a workspace member, and see who changed what. Concurrent changes are checked by case revision. Download the report, current case and latest history as a `soc-ticket-v1` JSON attachment; nothing is sent to a ticketing service.

The original email is not saved. Its analysis may contain email addresses, header metadata, extracted URLs and findings with quoted text. Treat tickets and stored reports as sensitive. Only submit emails you are allowed to process. Links are rendered as text; attachments and email HTML are never served by the app. This is a small pilot with a 150-case cap per workspace and a 2 MiB engine-output cap per case. Administrators manage membership, retention and deletion; there is no public signup, self-serve invite or deletion UI. Exports show the latest 500 events and indicate when older events remain. Sign-in sessions last up to one hour and are not automatically renewed. A Render Free instance may be slow to start after idle.

## Deploy on free tiers

1. In a dedicated Supabase Free project, turn off the database Data API and self-serve Auth signups. Keep Auth email/password sign-in enabled for administrator-provisioned accounts. Apply `sql/001_case_queue.sql` once as database owner.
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

The same-origin UI uses a secure, HTTP-only session cookie. An authenticated API client can send a Supabase Auth bearer token; mutations require the configured `Origin` header. Case creation: `POST /api/workspaces/{uuid}/cases/phishscope` with `Content-Type: message/rfc822` and raw email bytes. Queue: `GET /api/workspaces/{uuid}/cases`. Detail, edit and export: `GET` and `PATCH /api/cases/{uuid}`, and `GET /api/cases/{uuid}/ticket`. An edit includes the current integer `revision`, `status`, and nullable `assignee_id`.

Use a disposable local PostgreSQL database with `auth.users (id uuid primary key)` and the migration applied. Create a test login inheriting `soc_runtime`. Run `python -m pytest` with `SOC_TEST_OWNER_DSN` and `SOC_TEST_RUNTIME_DSN` pointing to localhost and `PHISHSCOPE_PUBLIC_FIXTURE` pointing to `tests/fixtures/signals/ham-dmarc_fail.eml` in the pinned PhishScope checkout. Tests compare the full report against the direct upstream CLI, use real PostgreSQL case/history transactions and check cross-workspace isolation. Only the Supabase Auth HTTP responses are test doubles in these local tests. The project does not seed production examples or display simulated findings.
