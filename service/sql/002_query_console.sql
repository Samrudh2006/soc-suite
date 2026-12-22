begin;
set local lock_timeout = '5s';

create table soc.query_rows (
    workspace_id uuid not null references soc.workspaces,
    case_id uuid not null references soc.cases on delete cascade,
    ordinal integer not null check (ordinal between 0 and 500),
    kind text not null,
    document jsonb not null check (jsonb_typeof(document) = 'object'),
    omitted integer not null default 0 check (omitted >= 0),
    primary key (case_id, ordinal)
);
create index on soc.query_rows (workspace_id, case_id);
alter table soc.query_rows enable row level security;
create policy query_rows_select on soc.query_rows for select to soc_runtime
    using (soc.can_access(workspace_id));
grant select on soc.query_rows to soc_runtime;

-- Extract only arrays even if an older report doesn't have a field or has null.
create function soc.q_array(j jsonb) returns jsonb immutable language sql set search_path = '' as $$
    select case when jsonb_typeof(j) = 'array' then j else '[]'::jsonb end
$$;

create function soc.q_values(variadic vals text[]) returns jsonb immutable language sql set search_path = '' as $$
    select coalesce(jsonb_agg(v order by first), '[]'::jsonb)
    from (select left(btrim(value),400) as v,min(n) as first
          from unnest(vals) with ordinality u(value,n)
          where nullif(btrim(value),'') is not null group by 1) as dedup
$$;

create function soc.q_projection(t text, r jsonb)
returns table (n integer, k text, data jsonb, omitted integer)
language sql immutable set search_path = '' as $$
with items as materialized (
    select spec.priority, spec.kind, e.value as f, e.ordinality
    from (values ('loghawk','alerts','alert',1),('loghawk','incidents','incident',2),
                 ('phishscope','findings','email_finding',1),('beaconhunter','beacons','beacon',1),
                 ('beaconhunter','sessions','session',2),('beaconhunter','dns_tunnels','dns_tunnel',3),
                 ('beaconhunter','capture_warnings','capture_warning',4)) as spec(tool,field,kind,priority)
    cross join lateral jsonb_array_elements(soc.q_array(r->spec.field)) with ordinality as e(value,ordinality)
    where spec.tool=t
), picked as (
    select i.* from items i order by priority,ordinality limit 500
), case_document as (
    select case when t='phishscope' then jsonb_build_object(
        'host',soc.q_values(r#>>'{email,from_domain}'),
        'domain',soc.q_values(variadic array[r#>>'{email,from_domain}'] || array(
          select u->>'host' from jsonb_array_elements(soc.q_array(r->'urls')) u limit 30)),
        'entity',soc.q_values(r#>>'{email,from_address}'), 'score',soc.q_values(r->>'score'),
        'verdict',soc.q_values(r->>'verdict'),'text',soc.q_values(r->>'action'))
      when t='beaconhunter' then jsonb_build_object('host',soc.q_values(variadic array(
          select value from jsonb_array_elements_text(soc.q_array(r->'monitored_hosts')) limit 30)))
      else '{}'::jsonb end as data
)
select 0,'case',case_document.data,greatest((select count(*)::int from items)-500,0) from case_document
union all
select (row_number() over (order by p.priority,p.ordinality))::int, p.kind,
    case when t='loghawk' then jsonb_build_object(
        'rule',soc.q_values(f->>'rule_id'),
        'host',soc.q_values(f#>>'{entities,host}'),
        'src',soc.q_values(f#>>'{entities,src_ip}'),
        'dst',soc.q_values(f#>>'{entities,dst_ip}',f#>>'{entities,dest_ip}'),
        'domain',soc.q_values(f#>>'{entities,domain}'),
        'technique',soc.q_values(variadic array(
            select v->>'id' from jsonb_array_elements(soc.q_array(f->'mitre')) v) || array(
            select v from jsonb_array_elements_text(soc.q_array(f->'techniques')) v)),
        'severity',soc.q_values(f->>'severity'), 'score',soc.q_values(f->>'risk'),
        'category',soc.q_values(f->>'data_source'),
        'entity',soc.q_values(variadic array(
            select value from jsonb_each_text(case when jsonb_typeof(f->'entities')='object' then f->'entities' else '{}'::jsonb end) limit 20)),
        'text',soc.q_values(variadic array[f->>'title',f->>'description'] || array(
            select v->>'message' from jsonb_array_elements(soc.q_array(f->'evidence')) v limit 5)))
      when t='phishscope' then jsonb_build_object(
        'rule',soc.q_values(f->>'code'), 'host',soc.q_values(r#>>'{email,from_domain}'),
        'domain',soc.q_values(r#>>'{email,from_domain}'),
        'entity',soc.q_values(r#>>'{email,from_address}'),'category',soc.q_values(f->>'category'),
        'score',soc.q_values(r->>'score'),'verdict',soc.q_values(r->>'verdict'),'text',soc.q_values(f->>'note'))
      when p.kind='capture_warning' then jsonb_build_object('category',soc.q_values('capture_warning'),
          'text',soc.q_values(f#>>'{}'))
      else jsonb_build_object(
        'rule',soc.q_values(p.kind),'category',soc.q_values(p.kind),
        'host',soc.q_values(f->>'client',f->>'server'),'src',soc.q_values(f->>'client'),
        'dst',soc.q_values(f->>'server'),'domain',soc.q_values(f->>'domain',f->>'sni'),
        'entity',soc.q_values(f->>'client',f->>'server',f->>'domain',f->>'sni'),
        'score',soc.q_values(f->>'score'),
        'text',soc.q_values(variadic array[f->>'domain',f->>'sni',f->>'method'] || array(
            select v from jsonb_array_elements_text(soc.q_array(f->'reasons')) v limit 8))) end,
    0
from picked p
$$;

-- The stored projection is populated by the database, not accepted from a client.
create function soc.q_index_case() returns trigger language plpgsql security definer set search_path = '' as $$
begin
    insert into soc.query_rows(workspace_id,case_id,ordinal,kind,document,omitted)
    select new.workspace_id,new.id,p.n,p.k,p.data,p.omitted from soc.q_projection(new.tool,new.findings) p;
    return new;
end;
$$;
create trigger query_index_after_insert after insert on soc.cases for each row execute function soc.q_index_case();
insert into soc.query_rows(workspace_id,case_id,ordinal,kind,document,omitted)
select c.workspace_id,c.id,p.n,p.k,p.data,p.omitted
from soc.cases c cross join lateral soc.q_projection(c.tool,c.findings) p;

create function soc.q_match(doc jsonb, field_name text, needle text) returns boolean
language sql immutable set search_path = '' as $$
    select case when field_name is null then exists (
        select 1 from jsonb_each(doc) a cross join lateral jsonb_array_elements_text(a.value) v(s)
        where lower(v.s) like lower(needle) escape chr(92))
    else exists (select 1 from jsonb_array_elements_text(coalesce(doc->field_name,'[]'::jsonb)) v(s)
         where lower(v.s) like lower(needle) escape chr(92)) end
$$;
revoke all on function soc.q_array(jsonb), soc.q_values(text[]), soc.q_projection(text,jsonb),
    soc.q_index_case(),soc.q_match(jsonb,text,text) from public;
grant execute on function soc.q_values(text[]), soc.q_match(jsonb,text,text) to soc_runtime;
analyze soc.query_rows;
analyze soc.cases;
commit;
