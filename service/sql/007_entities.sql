begin;
set local lock_timeout = '5s';

-- One row per piece of evidence that names something: a host, a user, an
-- address, a domain, a mailbox. Each row keeps the time the evidence happened,
-- the engine's own raw time beside it, and which clock that time came from,
-- because a mail header date and a capture timestamp in one column without
-- saying so is a quiet lie.
create table soc.entity_events (
    workspace_id uuid not null references soc.workspaces on delete cascade,
    case_id uuid not null references soc.cases on delete cascade,
    ordinal integer not null check (ordinal between 0 and 800),
    tool text not null check (tool in ('phishscope','loghawk','beaconhunter')),
    kind text not null check (kind in ('host','user','ip','domain','mailbox','hash')),
    value text not null check (length(value) between 1 and 200),
    event_ts timestamptz,
    raw_time text check (raw_time is null or length(raw_time) <= 80),
    time_basis text not null check (time_basis in ('log time','capture time','mail header date',
                                                   'mail header date without timezone','unreadable mail date')),
    summary text not null check (length(summary) between 1 and 300),
    finding_ref text not null check (length(finding_ref) between 1 and 40),
    primary key (case_id, ordinal)
);
create index entity_lookup on soc.entity_events (workspace_id, kind, lower(value), event_ts);
create index entity_timeline on soc.entity_events (workspace_id, kind, lower(value), event_ts nulls last);
alter table soc.entity_events enable row level security;
create policy entity_select on soc.entity_events for select to soc_runtime
    using (soc.can_access(workspace_id));
grant select on soc.entity_events to soc_runtime;

-- A mail header date is read with the offset the header carries. When the header
-- carries no offset the wall clock is kept and the row says so, rather than
-- pretending the timezone was known.
create function soc.mail_parts(raw text) returns table (ts timestamptz, has_zone boolean)
language sql immutable set search_path = '' as $$
    with parts as (
        select to_timestamp(substring(raw from '[0-9]{1,2} [A-Za-z]{3} [0-9]{4} [0-9]{2}:[0-9]{2}:[0-9]{2}'),
                            'DD Mon YYYY HH24:MI:SS')::timestamp as wall,
               substring(raw from '([+-][0-9]{4})[[:space:]]*$') as zone
    )
    select case
             when wall is null then null
             when zone is null then wall at time zone 'UTC'
             else (wall at time zone 'UTC') - make_interval(secs =>
                  (case when zone like '-%' then -1 else 1 end) *
                  (substring(zone from 2 for 2)::integer * 3600 + substring(zone from 4 for 2)::integer * 60))
           end,
           zone is not null
    from parts
$$;

-- What each engine's report says happened, when, and where in the report it says
-- it. Only fields the engine actually reported become rows.
create function soc.entity_rows(tool text, r jsonb, uploaded timestamptz)
returns table (kind text, value text, event_ts timestamptz, raw_time text,
               time_basis text, summary text, finding_ref text)
language sql immutable set search_path = '' as $$
    select * from (
        select 'host'::text as kind, a.v#>>'{entities,host}' as value,
               nullif(a.v->>'ts','')::timestamptz as event_ts, a.v->>'ts' as raw_time,
               'log time'::text as time_basis,
               left(coalesce(a.v->>'title', a.v->>'rule_id', 'alert'), 300) as summary,
               'alerts:' || (a.n - 1)::text as finding_ref
        from jsonb_array_elements(soc.q_array(r->'alerts')) with ordinality as a(v, n)
        union all
        select 'user', a.v#>>'{entities,user}', nullif(a.v->>'ts','')::timestamptz, a.v->>'ts', 'log time',
               left(coalesce(a.v->>'title', a.v->>'rule_id', 'alert'), 300), 'alerts:' || (a.n - 1)::text
        from jsonb_array_elements(soc.q_array(r->'alerts')) with ordinality as a(v, n)
        union all
        select 'ip', a.v#>>'{entities,src_ip}', nullif(a.v->>'ts','')::timestamptz, a.v->>'ts', 'log time',
               left(coalesce(a.v->>'title', a.v->>'rule_id', 'alert'), 300), 'alerts:' || (a.n - 1)::text
        from jsonb_array_elements(soc.q_array(r->'alerts')) with ordinality as a(v, n)
        union all
        select 'ip', a.v#>>'{entities,dst_ip}', nullif(a.v->>'ts','')::timestamptz, a.v->>'ts', 'log time',
               left(coalesce(a.v->>'title', a.v->>'rule_id', 'alert'), 300), 'alerts:' || (a.n - 1)::text
        from jsonb_array_elements(soc.q_array(r->'alerts')) with ordinality as a(v, n)
        union all
        select 'domain', d.v->>'domain', to_timestamp(nullif(d.v->>'first_seen','')::double precision),
               d.v->>'first_seen', 'capture time',
               left('DNS tunnel candidate, score ' || coalesce(d.v->>'score', '?'), 300),
               'dns_tunnels:' || (d.n - 1)::text
        from jsonb_array_elements(soc.q_array(r->'dns_tunnels')) with ordinality as d(v, n)
        union all
        select 'ip', d.v->>'client', to_timestamp(nullif(d.v->>'first_seen','')::double precision),
               d.v->>'first_seen', 'capture time',
               left('DNS tunnel client, score ' || coalesce(d.v->>'score', '?'), 300),
               'dns_tunnels:' || (d.n - 1)::text
        from jsonb_array_elements(soc.q_array(r->'dns_tunnels')) with ordinality as d(v, n)
        union all
        select 'ip', b.v->>'server',
               to_timestamp(nullif(coalesce(b.v->>'first_seen', r->>'start_ts'),'')::double precision),
               coalesce(b.v->>'first_seen', r->>'start_ts'), 'capture time',
               left('Beacon candidate, score ' || coalesce(b.v->>'score', '?'), 300),
               'beacons:' || (b.n - 1)::text
        from jsonb_array_elements(soc.q_array(r->'beacons')) with ordinality as b(v, n)
        union all
        select 'ip', b.v->>'client',
               to_timestamp(nullif(coalesce(b.v->>'first_seen', r->>'start_ts'),'')::double precision),
               coalesce(b.v->>'first_seen', r->>'start_ts'), 'capture time',
               left('Beacon client, score ' || coalesce(b.v->>'score', '?'), 300),
               'beacons:' || (b.n - 1)::text
        from jsonb_array_elements(soc.q_array(r->'beacons')) with ordinality as b(v, n)
        union all
        select 'host', h.v->>'host', to_timestamp(nullif(r->>'start_ts','')::double precision),
               r->>'start_ts', 'capture time', left('Host in the capture', 300),
               'hosts:' || (h.n - 1)::text
        from jsonb_array_elements(soc.q_array(r->'hosts')) with ordinality as h(v, n)
        union all
        select 'mailbox', r#>>'{email,from_address}', p.ts, r#>>'{email,date}',
               case when p.ts is null then 'unreadable mail date'
                    when p.has_zone then 'mail header date'
                    else 'mail header date without timezone' end,
               left('Sender of the reported email', 300), 'email'
        from soc.mail_parts(r#>>'{email,date}') p
        union all
        select 'domain', r#>>'{email,from_domain}', p.ts, r#>>'{email,date}',
               case when p.ts is null then 'unreadable mail date'
                    when p.has_zone then 'mail header date'
                    else 'mail header date without timezone' end,
               left('Sender domain', 300), 'email'
        from soc.mail_parts(r#>>'{email,date}') p
        union all
        select 'domain', u.v->>'host', p.ts, r#>>'{email,date}',
               case when p.ts is null then 'unreadable mail date'
                    when p.has_zone then 'mail header date'
                    else 'mail header date without timezone' end,
               left('Host a link in the email points at', 300),
               'urls:' || (u.n - 1)::text
        from jsonb_array_elements(soc.q_array(r->'urls')) with ordinality as u(v, n)
        cross join soc.mail_parts(r#>>'{email,date}') p
    ) rows
    where rows.value is not null and btrim(rows.value) <> ''
$$;

create function soc.index_entities() returns trigger language plpgsql security definer set search_path = '' as $$
declare
    total integer;
begin
    select count(*) into total from soc.entity_rows(new.tool, new.findings, new.created_at);
    if total > 800 then
        return new;
    end if;
    insert into soc.entity_events(workspace_id, case_id, ordinal, tool, kind, value, event_ts, raw_time,
                                  time_basis, summary, finding_ref)
    select new.workspace_id, new.id, (row_number() over (order by e.event_ts nulls last, e.kind, e.value))::integer,
           new.tool, e.kind, left(e.value, 200), e.event_ts, left(e.raw_time, 80), e.time_basis, e.summary, e.finding_ref
    from soc.entity_rows(new.tool, new.findings, new.created_at) e;
    return new;
end;
$$;
create trigger case_entities after insert on soc.cases for each row execute function soc.index_entities();

insert into soc.entity_events(workspace_id, case_id, ordinal, tool, kind, value, event_ts, raw_time,
                              time_basis, summary, finding_ref)
select c.workspace_id, c.id,
       (row_number() over (partition by c.id order by e.event_ts nulls last, e.kind, e.value))::integer,
       c.tool, e.kind, left(e.value, 200), e.event_ts, left(e.raw_time, 80), e.time_basis, e.summary, e.finding_ref
from soc.cases c cross join lateral soc.entity_rows(c.tool, c.findings, c.created_at) e
where (select count(*) from soc.entity_rows(c.tool, c.findings, c.created_at)) <= 800;

analyze soc.entity_events;
commit;
