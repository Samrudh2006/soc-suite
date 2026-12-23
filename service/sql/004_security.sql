begin;
set local lock_timeout = '5s';

-- Roles: owner administers, analyst writes cases, viewer reads.
alter table soc.members add column role text not null default 'owner'
    check (role in ('owner','analyst','viewer'));
create index on soc.members (workspace_id, role);

create function soc.can_write(wid uuid) returns boolean language sql stable
security definer set search_path = '' as $$
    select exists (select 1 from soc.members
                   where workspace_id = wid and user_id = soc.actor() and role in ('owner','analyst'))
$$;
create function soc.can_admin(wid uuid) returns boolean language sql stable
security definer set search_path = '' as $$
    select exists (select 1 from soc.members
                   where workspace_id = wid and user_id = soc.actor() and role = 'owner')
$$;
revoke all on function soc.can_write(uuid), soc.can_admin(uuid) from public;
grant execute on function soc.can_write(uuid), soc.can_admin(uuid) to soc_runtime;

drop policy case_insert on soc.cases;
drop policy case_update on soc.cases;
create policy case_insert on soc.cases for insert to soc_runtime
    with check (soc.can_write(workspace_id) and created_by = soc.actor());
create policy case_update on soc.cases for update to soc_runtime
    using (soc.can_write(workspace_id)) with check (soc.can_write(workspace_id));

-- Hash-chained audit log. One chain per workspace; each entry hashes the
-- previous hash, its own position and its own content.
create table soc.audit_chain (
    workspace_id uuid not null references soc.workspaces on delete cascade,
    seq bigint not null check (seq >= 1),
    actor uuid,
    action text not null check (length(action) between 1 and 60),
    payload jsonb not null,
    prev_hash text,
    hash text not null check (length(hash) = 64),
    happened_at timestamptz not null default statement_timestamp(),
    primary key (workspace_id, seq)
);
create table soc.audit_head (
    workspace_id uuid primary key references soc.workspaces on delete cascade,
    seq bigint not null,
    hash text not null
);
alter table soc.audit_chain enable row level security;
create policy audit_select on soc.audit_chain for select to soc_runtime using (soc.can_access(workspace_id));
grant select on soc.audit_chain to soc_runtime;

create function soc.audit_hash(prev text, wid uuid, seq_no bigint, act text, body jsonb)
returns text language sql immutable set search_path = '' as $$
    select encode(extensions.digest(
        coalesce(prev, '') || '|' || wid::text || '|' || seq_no::text || '|' || act || '|' || body::text,
        'sha256'), 'hex')
$$;

create function soc.audit_append(wid uuid, who uuid, act text, body jsonb)
returns bigint language plpgsql security definer set search_path = '' as $$
declare
    previous text;
    seq_no bigint;
    digest text;
begin
    perform pg_advisory_xact_lock(hashtextextended(wid::text, 7));
    select h.hash, h.seq into previous, seq_no from soc.audit_head h where h.workspace_id = wid;
    seq_no := coalesce(seq_no, 0) + 1;
    digest := soc.audit_hash(previous, wid, seq_no, act, body);
    insert into soc.audit_chain(workspace_id, seq, actor, action, payload, prev_hash, hash)
    values (wid, seq_no, who, left(act, 60), body, previous, digest);
    insert into soc.audit_head(workspace_id, seq, hash) values (wid, seq_no, digest)
    on conflict (workspace_id) do update set seq = excluded.seq, hash = excluded.hash;
    return seq_no;
end;
$$;
revoke all on function soc.audit_hash(text,uuid,bigint,text,jsonb), soc.audit_append(uuid,uuid,text,jsonb) from public;
grant execute on function soc.audit_append(uuid,uuid,text,jsonb) to soc_runtime;

create function soc.audit_verify(wid uuid)
returns table (ok boolean, checked integer, first_bad_seq bigint, reason text)
language plpgsql security definer set search_path = '' as $$
declare
    entry record;
    previous text := null;
    expected bigint := 1;
    seen integer := 0;
begin
    for entry in select * from soc.audit_chain c where c.workspace_id = wid order by c.seq loop
        if entry.seq <> expected then
            return query select false, seen, entry.seq, 'missing entry before this one'::text;
            return;
        end if;
        if entry.prev_hash is distinct from previous then
            return query select false, seen, entry.seq, 'previous hash does not match the entry before it'::text;
            return;
        end if;
        if entry.hash <> soc.audit_hash(previous, wid, entry.seq, entry.action, entry.payload) then
            return query select false, seen, entry.seq, 'content does not match its hash'::text;
            return;
        end if;
        previous := entry.hash;
        expected := expected + 1;
        seen := seen + 1;
    end loop;
    return query select true, seen, null::bigint, 'chain intact'::text;
end;
$$;
revoke all on function soc.audit_verify(uuid) from public;
grant execute on function soc.audit_verify(uuid) to soc_runtime;

-- Every case write appends to the chain from inside the database.
create function soc.audit_case_write() returns trigger language plpgsql security definer set search_path = '' as $$
begin
    if TG_OP = 'INSERT' then
        perform soc.audit_append(new.workspace_id, soc.actor(), 'case.created',
            jsonb_build_object('case', new.id, 'tool', new.tool, 'title', new.title));
    elsif (old.status, old.assignee_id) is distinct from (new.status, new.assignee_id) then
        perform soc.audit_append(new.workspace_id, soc.actor(), 'case.updated',
            jsonb_build_object('case', new.id, 'status_from', old.status, 'status_to', new.status,
                               'assignee_from', old.assignee_id, 'assignee_to', new.assignee_id));
    end if;
    return null;
end;
$$;
revoke all on function soc.audit_case_write() from public;
create trigger case_audit after insert or update on soc.cases for each row execute function soc.audit_case_write();

-- Idempotent writes: one stored response per workspace and key.
create table soc.idempotency (
    workspace_id uuid not null references soc.workspaces on delete cascade,
    key text not null check (length(key) between 8 and 100),
    actor uuid not null,
    method text not null,
    path text not null,
    request_hash text not null,
    status integer,
    response jsonb,
    created_at timestamptz not null default statement_timestamp(),
    primary key (workspace_id, key)
);
alter table soc.idempotency enable row level security;
revoke all on soc.idempotency from public;

create function soc.idem_begin(wid uuid, idem text, who uuid, verb text, target text, body_hash text)
returns table (state text, status integer, response jsonb)
language plpgsql security definer set search_path = '' as $$
declare
    existing soc.idempotency;
begin
    insert into soc.idempotency(workspace_id, key, actor, method, path, request_hash)
    values (wid, idem, who, left(verb, 10), left(target, 200), body_hash)
    on conflict (workspace_id, key) do nothing;
    if found then
        return query select 'new'::text, null::integer, null::jsonb;
        return;
    end if;
    select * into existing from soc.idempotency i where i.workspace_id = wid and i.key = idem;
    if existing.request_hash <> body_hash or existing.actor <> who
       or existing.method <> left(verb, 10) or existing.path <> left(target, 200) then
        return query select 'conflict'::text, null::integer, null::jsonb;
    elsif existing.response is null then
        return query select 'in_progress'::text, null::integer, null::jsonb;
    else
        return query select 'replay'::text, existing.status, existing.response;
    end if;
end;
$$;

create function soc.idem_finish(wid uuid, idem text, code integer, body jsonb)
returns void language sql security definer set search_path = '' as $$
    update soc.idempotency set status = code, response = body
    where workspace_id = wid and key = idem and response is null
$$;
revoke all on function soc.idem_begin(uuid,text,uuid,text,text,text), soc.idem_finish(uuid,text,integer,jsonb) from public;
grant execute on function soc.idem_begin(uuid,text,uuid,text,text,text), soc.idem_finish(uuid,text,integer,jsonb) to soc_runtime;
commit;
