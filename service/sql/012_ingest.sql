-- The signed ingest path: an engine posts an alert instead of an analyst uploading a file.
--
-- Three properties matter here and each one lives in the database rather than in the app:
-- a token is stored as a hash and can never be read back, one alert id from one engine is
-- one case, and a token can only create so many cases a minute. The case it creates is an
-- ordinary case: the same table, the same audit chain, the same playbook, so nothing
-- downstream has to know how it arrived.
begin;

-- A case says how it arrived. Nothing else about it changes.
alter table soc.cases add column source text not null default 'upload'
    check (source in ('upload', 'ingest'));

create table soc.ingest_tokens (
    id uuid primary key default gen_random_uuid(),
    workspace_id uuid not null references soc.workspaces,
    label text not null check (length(label) between 1 and 60),
    token_hash text not null unique,
    created_by uuid not null,
    created_at timestamptz not null default statement_timestamp(),
    last_used_at timestamptz,
    revoked_at timestamptz,
    foreign key (workspace_id, created_by) references soc.members
);
create index on soc.ingest_tokens (workspace_id, created_at desc);

create table soc.ingest_receipts (
    id bigint generated always as identity primary key,
    workspace_id uuid not null references soc.workspaces,
    token_id uuid not null references soc.ingest_tokens,
    tool text not null check (tool in ('phishscope', 'loghawk', 'beaconhunter')),
    alert_id text not null check (length(alert_id) between 1 and 200),
    case_id uuid not null references soc.cases on delete cascade,
    received_at timestamptz not null default statement_timestamp(),
    -- The engine's own id is the dedupe key: the same alert posted twice is one case.
    unique (workspace_id, tool, alert_id)
);
create index on soc.ingest_receipts (token_id, received_at desc);
create index on soc.ingest_receipts (case_id);

alter table soc.ingest_tokens enable row level security;
alter table soc.ingest_receipts enable row level security;
create policy ingest_token_select on soc.ingest_tokens for select to soc_runtime
    using (soc.can_access(workspace_id));
create policy ingest_receipt_select on soc.ingest_receipts for select to soc_runtime
    using (soc.can_access(workspace_id));
-- The runtime role can list a token's label and when it was last used. It cannot read
-- token_hash at all: the grant is per column and that column is not in it, so no query the
-- application can make returns a stored token.
grant select (id, workspace_id, label, created_at, last_used_at, revoked_at)
    on soc.ingest_tokens to soc_runtime;
grant select (id, workspace_id, token_id, tool, alert_id, case_id, received_at)
    on soc.ingest_receipts to soc_runtime;

-- Mint a token. The plaintext exists in the response and nowhere else: the row keeps only
-- its SHA-256, so a later read of the table cannot reconstruct it.
create or replace function soc.create_ingest_token(p_workspace uuid, p_label text)
returns table(token text, id uuid, created_at timestamptz)
language plpgsql security definer set search_path = '' as $$
declare
    v_token text;
    v_id uuid;
    v_at timestamptz;
begin
    if not soc.can_access(p_workspace) then
        raise exception 'You are not a member of that workspace.' using errcode = '42501';
    end if;
    if (select count(*) from soc.ingest_tokens k
         where k.workspace_id = p_workspace and k.revoked_at is null) >= 10 then
        raise exception 'This workspace has ten live ingest tokens. Revoke one first.'
            using errcode = '53400';
    end if;
    v_token := 'soc_ing_' || replace(gen_random_uuid()::text, '-', '')
                           || replace(gen_random_uuid()::text, '-', '');
    insert into soc.ingest_tokens(workspace_id, label, token_hash, created_by)
    values (p_workspace, p_label,
            encode(sha256(convert_to(v_token, 'UTF8')), 'hex'), soc.actor())
    returning ingest_tokens.id, ingest_tokens.created_at into v_id, v_at;
    return query select v_token, v_id, v_at;
end;
$$;

create or replace function soc.revoke_ingest_token(p_workspace uuid, p_id uuid)
returns timestamptz
language plpgsql security definer set search_path = '' as $$
declare
    v_at timestamptz;
begin
    if not soc.can_access(p_workspace) then
        raise exception 'You are not a member of that workspace.' using errcode = '42501';
    end if;
    update soc.ingest_tokens
       set revoked_at = statement_timestamp()
     where id = p_id and workspace_id = p_workspace and revoked_at is null
    returning revoked_at into v_at;
    return v_at;
end;
$$;

-- One alert in, one case out. Authenticates the token, refuses a repeat of an alert id it
-- already has, holds the token to a per-minute limit, and writes the case through the same
-- insert path an upload uses, so the audit entry, the case event and the entity timeline
-- are all produced exactly as they are for an uploaded case.
create or replace function soc.ingest_alert(
    p_token text, p_tool text, p_alert_id text, p_revision text, p_title text,
    p_findings jsonb, p_per_minute integer default 60)
returns table(case_id uuid, duplicate boolean, received_at timestamptz)
language plpgsql security definer set search_path = '' as $$
declare
    v_token soc.ingest_tokens;
    v_existing soc.ingest_receipts;
    v_case uuid;
    v_at timestamptz;
    v_recent integer;
begin
    select * into v_token from soc.ingest_tokens k
     where k.token_hash = encode(sha256(convert_to(p_token, 'UTF8')), 'hex');
    if not found or v_token.revoked_at is not null then
        raise exception 'That ingest token is not valid.' using errcode = '28000';
    end if;
    -- Two copies of one alert arriving together must not both open a case, so the
    -- check and the insert are serialized on the engine's own id.
    perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
        v_token.workspace_id::text || '|' || p_tool || '|' || p_alert_id, 0));
    select * into v_existing from soc.ingest_receipts r
     where r.workspace_id = v_token.workspace_id and r.tool = p_tool and r.alert_id = p_alert_id;
    if found then
        update soc.ingest_tokens set last_used_at = statement_timestamp() where id = v_token.id;
        return query select v_existing.case_id, true, v_existing.received_at;
        return;
    end if;
    select count(*) into v_recent from soc.ingest_receipts r
     where r.token_id = v_token.id
       and r.received_at > statement_timestamp() - interval '1 minute';
    if v_recent >= p_per_minute then
        raise exception 'This token has sent % alerts in the last minute.', v_recent
            using errcode = '53400';
    end if;
    if (select count(*) from soc.cases c where c.workspace_id = v_token.workspace_id) >= 150 then
        raise exception 'This workspace has reached its 150-case limit.' using errcode = '54000';
    end if;
    -- The case belongs to the member who minted the token, because a case needs an author
    -- and the engine is not a person. The source column and the audit entry say it arrived
    -- by ingest, so the record never reads as if an analyst typed it in.
    perform set_config('soc.actor_id', v_token.created_by::text, true);
    insert into soc.cases(workspace_id, created_by, tool, engine_revision, title, findings, source)
    values (v_token.workspace_id, v_token.created_by, p_tool, p_revision, p_title, p_findings, 'ingest')
    returning id into v_case;
    insert into soc.ingest_receipts(workspace_id, token_id, tool, alert_id, case_id)
    values (v_token.workspace_id, v_token.id, p_tool, p_alert_id, v_case)
    returning ingest_receipts.received_at into v_at;
    update soc.ingest_tokens set last_used_at = statement_timestamp() where id = v_token.id;
    return query select v_case, false, v_at;
end;
$$;

revoke all on function soc.create_ingest_token(uuid, text) from public;
revoke all on function soc.revoke_ingest_token(uuid, uuid) from public;
revoke all on function soc.ingest_alert(text, text, text, text, text, jsonb, integer) from public;
grant execute on function soc.create_ingest_token(uuid, text) to soc_runtime;
grant execute on function soc.revoke_ingest_token(uuid, uuid) to soc_runtime;
grant execute on function soc.ingest_alert(text, text, text, text, text, jsonb, integer) to soc_runtime;

-- The audit entry for an opened case now says how it arrived. Everything else in this
-- function is migration 010's version, unchanged, including the reopen fields it added.
create or replace function soc.audit_case_write() returns trigger language plpgsql
security definer set search_path = '' as $$
declare
    run soc.playbook_runs;
    open_steps text[];
begin
    if TG_OP = 'INSERT' then
        perform soc.audit_append(new.workspace_id, soc.actor(), 'case.created',
            jsonb_build_object('case', new.id, 'tool', new.tool, 'title', new.title,
                               'source', new.source));
    elsif (old.status, old.assignee_id, old.disposition, old.close_reason)
          is distinct from (new.status, new.assignee_id, new.disposition, new.close_reason) then
        select * into run from soc.playbook_runs r where r.case_id = new.id;
        if found then
            select coalesce(array_agg(s.value->>'id' order by s.position), '{}')
              into open_steps
              from jsonb_array_elements(run.steps) with ordinality as s(value, position)
             where coalesce((s.value->>'required')::boolean, true)
               and not exists (select 1 from soc.playbook_steps p
                               where p.run_id = run.id and p.step_id = s.value->>'id'
                                 and p.outcome = 'done');
        end if;
        perform soc.audit_append(new.workspace_id, soc.actor(),
            case when new.status = 'closed' then 'case.closed' else 'case.updated' end,
            jsonb_build_object('case', new.id,
                'status_from', old.status, 'status_to', new.status,
                'assignee_from', old.assignee_id, 'assignee_to', new.assignee_id,
                'disposition', new.disposition, 'reason', new.close_reason,
                'open_steps', coalesce(to_jsonb(open_steps), '[]'::jsonb),
                'playbook_canceled', coalesce(run.canceled_at is not null, false),
                'reopen_reason', new.reopen_reason,
                'previous_disposition', new.previous_disposition,
                'previous_close_reason', new.previous_close_reason));
    end if;
    return null;
end;
$$;
commit;
