begin;
create schema soc;
revoke all on schema soc from public;
create role soc_runtime nologin noinherit;
grant usage on schema soc to soc_runtime;

create table soc.workspaces (
    id uuid primary key default gen_random_uuid(),
    name text not null check (length(name) between 1 and 100)
);
create table soc.members (
    workspace_id uuid not null references soc.workspaces,
    user_id uuid not null references auth.users(id),
    name text not null check (length(name) between 1 and 80),
    primary key (workspace_id, user_id)
);
create table soc.cases (
    id uuid primary key default gen_random_uuid(),
    workspace_id uuid not null references soc.workspaces,
    created_by uuid not null,
    assignee_id uuid,
    status text not null default 'open' check (status in ('open','in_review','closed')),
    tool text not null check (tool in ('phishscope','loghawk','beaconhunter')),
    engine_revision text not null check (engine_revision ~ '^[0-9a-f]{40}$'),
    title text not null check (length(title) between 1 and 200),
    findings jsonb not null check (jsonb_typeof(findings) = 'object'),
    revision integer not null default 1 check (revision >= 1),
    created_at timestamptz not null default statement_timestamp(),
    updated_at timestamptz not null default statement_timestamp(),
    foreign key (workspace_id, created_by) references soc.members,
    foreign key (workspace_id, assignee_id) references soc.members
);
create index on soc.cases (workspace_id, created_at desc, id desc);
create table soc.case_events (
    id bigint generated always as identity primary key,
    case_id uuid not null references soc.cases on delete cascade,
    actor_id uuid not null,
    kind text not null check (kind in ('created','updated')),
    changes jsonb not null,
    happened_at timestamptz not null default statement_timestamp()
);
create index on soc.case_events (case_id, id desc);

create function soc.actor() returns uuid language sql stable set search_path = '' as $$
    select nullif(pg_catalog.current_setting('soc.actor_id', true), '')::uuid
$$;
-- Security definer avoids recursive member RLS. Returns membership for the
-- transaction's verified user only; no caller-supplied user id.
create function soc.can_access(wid uuid) returns boolean language sql stable
security definer set search_path = '' as $$
    select exists (select 1 from soc.members where workspace_id = wid and user_id = soc.actor())
$$;
revoke all on function soc.actor(), soc.can_access(uuid) from public;
grant execute on function soc.actor(), soc.can_access(uuid) to soc_runtime;

alter table soc.workspaces enable row level security;
alter table soc.members enable row level security;
alter table soc.cases enable row level security;
alter table soc.case_events enable row level security;
create policy workspace_select on soc.workspaces for select to soc_runtime using (soc.can_access(id));
create policy member_select on soc.members for select to soc_runtime using (soc.can_access(workspace_id));
create policy case_select on soc.cases for select to soc_runtime using (soc.can_access(workspace_id));
create policy case_insert on soc.cases for insert to soc_runtime
    with check (soc.can_access(workspace_id) and created_by = soc.actor());
create policy case_update on soc.cases for update to soc_runtime
    using (soc.can_access(workspace_id)) with check (soc.can_access(workspace_id));
create policy event_select on soc.case_events for select to soc_runtime
    using (exists (select 1 from soc.cases where id = case_id));
grant select on soc.workspaces, soc.members, soc.cases, soc.case_events to soc_runtime;
grant insert (workspace_id,created_by,tool,engine_revision,title,findings) on soc.cases to soc_runtime;
grant update (status, assignee_id) on soc.cases to soc_runtime;

create function soc.case_revision() returns trigger language plpgsql set search_path = '' as $$
begin
    if (old.status, old.assignee_id) is distinct from (new.status,new.assignee_id) then
        new.revision := old.revision + 1;
        new.updated_at := pg_catalog.statement_timestamp();
    end if;
    return new;
end;
$$;
create function soc.record_event() returns trigger language plpgsql security definer set search_path = '' as $$
begin
    if TG_OP = 'INSERT' then
        insert into soc.case_events(case_id, actor_id, kind, changes)
        values (new.id, soc.actor(), 'created', jsonb_build_object('status',new.status));
    elsif old.revision <> new.revision then
        insert into soc.case_events(case_id, actor_id, kind, changes)
        values (new.id, soc.actor(), 'updated', jsonb_build_object(
            'status_from',old.status,'status_to',new.status,
            'assignee_from',old.assignee_id,'assignee_to',new.assignee_id));
    end if;
    return null;
end;
$$;
revoke all on function soc.case_revision(), soc.record_event() from public;
create trigger case_revision before update on soc.cases for each row execute function soc.case_revision();
create trigger case_event after insert or update on soc.cases for each row execute function soc.record_event();
commit;
