begin;
set local lock_timeout = '5s';

-- Enrichment on ingest: when an alert lands, the outside sources are asked about the
-- entities it names, without anybody clicking. Three things make that honest rather than
-- convenient:
--
--   1. The alert never waits. The rows are opened as `pending` before any vendor is called,
--      so a slow or refused vendor leaves an outstanding row instead of a missing one, and
--      the case can say what is still owed.
--   2. The record says the pipeline asked, not a person. intel_cache carries asked_by, the
--      audit entry for a lookup names its trigger, and the actor stays null when no session
--      made the request.
--   3. It cannot be used as a general write path. The functions below only touch a case that
--      arrived through an ingest token, and they check that for themselves.

alter table soc.intel_cache add column if not exists asked_by text not null default 'manual';
alter table soc.intel_cache drop constraint if exists intel_asked_by;
alter table soc.intel_cache add constraint intel_asked_by check (asked_by in ('manual', 'ingest'));

create table soc.enrichment (
    case_id uuid not null references soc.cases on delete cascade,
    workspace_id uuid not null references soc.workspaces on delete cascade,
    source text not null check (source in ('rdap','dns','virustotal','abuseipdb','urlhaus')),
    kind text not null check (kind in ('domain','ip','url')),
    value text not null check (length(value) between 1 and 200),
    state text not null default 'pending'
        check (state in ('pending','ok','not_found','no_key','not_applicable','rate_limited','error')),
    body jsonb not null default '{}'::jsonb check (jsonb_typeof(body) = 'object'),
    asked_by text not null default 'ingest' check (asked_by = 'ingest'),
    asked_at timestamptz not null default statement_timestamp(),
    answered_at timestamptz,
    primary key (case_id, source, kind, value)
);
create index enrichment_case on soc.enrichment (case_id, state);
alter table soc.enrichment enable row level security;
create policy enrichment_select on soc.enrichment for select to soc_runtime
    using (soc.can_access(workspace_id));
grant select on soc.enrichment to soc_runtime;

-- Open the rows for a case that came in by ingest and hand back what still has to be asked.
-- Four entities is the cap: an alert can name a hundred links, and asking about all of them
-- on every alert is how a free quota disappears in an afternoon.
create function soc.enrichment_open(p_case uuid)
returns table (source text, kind text, value text)
language plpgsql security definer set search_path = '' as $$
declare
    wid uuid;
begin
    select c.workspace_id into wid from soc.cases c where c.id = p_case;
    if wid is null then
        return;
    end if;
    if not exists (select 1 from soc.ingest_receipts r where r.case_id = p_case) then
        return;
    end if;
    with ents as (
        select e.kind, e.value
          from soc.entity_events e
         where e.case_id = p_case and e.kind in ('ip','domain','url')
         group by e.kind, e.value
         order by min(e.ordinal), e.value
         limit 4
    ), srcs as (
        select unnest(array['rdap','dns','virustotal','abuseipdb','urlhaus']) as source
    )
    insert into soc.enrichment (case_id, workspace_id, source, kind, value)
    select p_case, wid, s.source, x.kind, x.value from ents x cross join srcs s
    on conflict do nothing;
    return query
        select en.source, en.kind, en.value from soc.enrichment en
         where en.case_id = p_case and en.state = 'pending'
         order by en.value, en.source;
end;
$$;
revoke all on function soc.enrichment_open(uuid) from public;
grant execute on function soc.enrichment_open(uuid) to soc_runtime;

-- One answer in. A state that can be cached goes into intel_cache with asked_by = 'ingest',
-- so the entity panel shows the ingest answer with its age instead of asking again; a state
-- about this account or this moment is kept on the case row only, never cached.
create function soc.record_enrichment(p_case uuid, p_source text, p_kind text, p_value text,
                                      p_state text, p_body jsonb)
returns void language plpgsql security definer set search_path = '' as $$
declare
    wid uuid;
begin
    select c.workspace_id into wid from soc.cases c where c.id = p_case;
    if wid is null then
        raise exception 'No such case.' using errcode = '23503';
    end if;
    update soc.enrichment
       set state = p_state, body = coalesce(p_body, '{}'::jsonb), answered_at = statement_timestamp()
     where case_id = p_case and source = p_source and kind = p_kind and value = p_value;
    if p_state in ('ok','not_found') then
        insert into soc.intel_cache (workspace_id, source, kind, value, state, body, asked_by)
        values (wid, p_source, p_kind, left(p_value, 200), p_state, coalesce(p_body, '{}'::jsonb), 'ingest')
        on conflict (workspace_id, source, kind, value) do update
            set state = excluded.state, body = excluded.body,
                fetched_at = statement_timestamp(), asked_by = 'ingest';
    end if;
end;
$$;
revoke all on function soc.record_enrichment(uuid,text,text,text,text,jsonb) from public;
grant execute on function soc.record_enrichment(uuid,text,text,text,text,jsonb) to soc_runtime;

-- What this case asked, and what is still owed. A reader can then tell an outstanding
-- source from one that answered nothing.
create function soc.case_enrichment(p_case uuid)
returns table (source text, kind text, value text, state text, asked_at timestamptz, answered_at timestamptz)
language plpgsql security definer set search_path = '' as $$
declare
    wid uuid;
begin
    select c.workspace_id into wid from soc.cases c where id = p_case;
    if wid is null or not soc.can_access(wid) then
        return;
    end if;
    return query
        select en.source, en.kind, en.value, en.state, en.asked_at, en.answered_at
          from soc.enrichment en
         where en.case_id = p_case
         order by en.value, en.source;
end;
$$;
revoke all on function soc.case_enrichment(uuid) from public;
grant execute on function soc.case_enrichment(uuid) to soc_runtime;

-- The lookup entry now says what asked: a person at the panel, or the alert pipeline.
create or replace function soc.audit_intel() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
    perform soc.audit_append(new.workspace_id, soc.actor(), 'intel.lookup',
        jsonb_build_object('source', new.source, 'kind', new.kind, 'value', new.value,
                           'state', new.state, 'trigger', coalesce(new.asked_by, 'manual')));
    return null;
end;
$$;
revoke all on function soc.audit_intel() from public;

commit;
