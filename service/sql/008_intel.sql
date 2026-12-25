begin;
set local lock_timeout = '5s';

-- What an outside source said about a value, and when we asked. The cache is per
-- workspace so one analyst's lookups are not another's record, and it keeps the
-- answer and its age so a page can say how old it is instead of implying it is live.
create table soc.intel_cache (
    workspace_id uuid not null references soc.workspaces on delete cascade,
    source text not null check (source in ('rdap','dns','virustotal','abuseipdb','urlhaus')),
    kind text not null check (kind in ('domain','ip','url')),
    value text not null check (length(value) between 1 and 200),
    state text not null check (state in ('ok','no_key','not_found','error')),
    body jsonb not null default '{}'::jsonb check (jsonb_typeof(body) = 'object'),
    fetched_at timestamptz not null default statement_timestamp(),
    primary key (workspace_id, source, kind, value)
);
alter table soc.intel_cache enable row level security;
create policy intel_select on soc.intel_cache for select to soc_runtime
    using (soc.can_access(workspace_id));
grant select on soc.intel_cache to soc_runtime;

create function soc.record_intel(p_workspace uuid, p_source text, p_kind text, p_value text,
                                 p_state text, p_body jsonb)
returns timestamptz language plpgsql security definer set search_path = '' as $$
declare
    stamp timestamptz := statement_timestamp();
begin
    if not soc.can_write(p_workspace) then
        raise exception 'This account cannot write in that workspace.' using errcode = '42501';
    end if;
    insert into soc.intel_cache(workspace_id, source, kind, value, state, body, fetched_at)
    values (p_workspace, p_source, p_kind, left(p_value, 200), p_state, coalesce(p_body, '{}'::jsonb), stamp)
    on conflict (workspace_id, source, kind, value) do update
        set state = excluded.state, body = excluded.body, fetched_at = excluded.fetched_at;
    return stamp;
end;
$$;
revoke all on function soc.record_intel(uuid,text,text,text,text,jsonb) from public;
grant execute on function soc.record_intel(uuid,text,text,text,text,jsonb) to soc_runtime;

-- A lookup is a read of an outside system about an entity in a case, so it goes
-- into the audit chain beside the case work it informed.
create function soc.audit_intel() returns trigger language plpgsql security definer set search_path = '' as $$
begin
    perform soc.audit_append(new.workspace_id, soc.actor(), 'intel.lookup',
        jsonb_build_object('source', new.source, 'kind', new.kind, 'value', new.value, 'state', new.state));
    return null;
end;
$$;
revoke all on function soc.audit_intel() from public;
create trigger intel_audit after insert on soc.intel_cache for each row execute function soc.audit_intel();
commit;
