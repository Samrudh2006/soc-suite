begin;
set local lock_timeout = '5s';

-- A case closes with a disposition and a written reason, or it does not close.
-- Both columns live on the case so an export and a search see them without a join.
alter table soc.cases add column disposition text
    check (disposition is null or disposition in ('true_positive','false_positive','benign'));
alter table soc.cases add column close_reason text
    check (close_reason is null or length(close_reason) between 40 and 2000);
grant update (disposition, close_reason) on soc.cases to soc_runtime;

-- A run is the record of one playbook followed on one case. The step list is
-- copied into the run, so editing a playbook later never rewrites what an
-- analyst was asked to do on a case they already closed.
create table soc.playbook_runs (
    id uuid primary key default gen_random_uuid(),
    workspace_id uuid not null references soc.workspaces on delete cascade,
    case_id uuid not null references soc.cases on delete cascade,
    playbook_id text not null check (playbook_id ~ '^[a-z][a-z0-9-]{2,59}$'),
    playbook_version integer not null check (playbook_version between 1 and 1000),
    steps jsonb not null check (jsonb_typeof(steps) = 'array'
                               and jsonb_array_length(steps) between 3 and 20),
    started_by uuid not null,
    started_at timestamptz not null default statement_timestamp(),
    unique (case_id)
);
create index on soc.playbook_runs (workspace_id, started_at desc);

create table soc.playbook_steps (
    run_id uuid not null references soc.playbook_runs on delete cascade,
    step_id text not null check (step_id ~ '^[a-z][a-z0-9-]{1,39}$'),
    actor_id uuid not null,
    outcome text not null check (outcome in ('done','skipped')),
    choice text check (choice is null or length(choice) between 1 and 60),
    note text not null check (length(note) between 15 and 2000),
    evidence jsonb not null default '{}'::jsonb check (jsonb_typeof(evidence) = 'object'),
    happened_at timestamptz not null default statement_timestamp(),
    primary key (run_id, step_id)
);

alter table soc.playbook_runs enable row level security;
alter table soc.playbook_steps enable row level security;
create policy run_select on soc.playbook_runs for select to soc_runtime
    using (soc.can_access(workspace_id));
create policy step_select on soc.playbook_steps for select to soc_runtime
    using (exists (select 1 from soc.playbook_runs r where r.id = run_id and soc.can_access(r.workspace_id)));
grant select on soc.playbook_runs, soc.playbook_steps to soc_runtime;

-- Writes go through these two functions so the rules hold even if the HTTP
-- layer is bypassed: the actor must be able to write in the case's workspace,
-- the step must exist in the run's snapshot, and a required step cannot be
-- skipped.
create function soc.start_playbook(p_case uuid, p_playbook text, p_version integer, p_steps jsonb)
returns uuid language plpgsql security definer set search_path = '' as $$
declare
    target soc.cases;
    new_run uuid := gen_random_uuid();
begin
    select * into target from soc.cases c where c.id = p_case;
    if not found then
        raise exception 'Case not found.' using errcode = '42501';
    end if;
    if not soc.can_write(target.workspace_id) then
        raise exception 'This account cannot write in that workspace.' using errcode = '42501';
    end if;
    if jsonb_typeof(p_steps) <> 'array' or jsonb_array_length(p_steps) < 3 then
        raise exception 'A playbook needs at least three steps.' using errcode = '22023';
    end if;
    if exists (select 1 from soc.playbook_runs r where r.case_id = p_case) then
        raise exception 'This case already has a playbook run.' using errcode = '23505';
    end if;
    insert into soc.playbook_runs(id, workspace_id, case_id, playbook_id, playbook_version, steps, started_by)
    values (new_run, target.workspace_id, p_case, p_playbook, p_version, p_steps, soc.actor());
    return new_run;
end;
$$;

create function soc.record_playbook_step(p_run uuid, p_step text, p_outcome text,
                                         p_choice text, p_note text, p_evidence jsonb)
returns timestamptz language plpgsql security definer set search_path = '' as $$
declare
    run soc.playbook_runs;
    spec jsonb;
    prior soc.playbook_steps;
    stamp timestamptz := statement_timestamp();
begin
    select * into run from soc.playbook_runs r where r.id = p_run;
    if not found then
        raise exception 'Playbook run not found.' using errcode = '42501';
    end if;
    if not soc.can_write(run.workspace_id) then
        raise exception 'This account cannot write in that workspace.' using errcode = '42501';
    end if;
    select s.value into spec from jsonb_array_elements(run.steps) s where s.value->>'id' = p_step;
    if spec is null then
        raise exception 'No step % in this playbook run.', left(coalesce(p_step, ''), 40) using errcode = '22023';
    end if;
    if p_outcome = 'skipped' and coalesce((spec->>'required')::boolean, true) then
        raise exception 'Step "%" is required and cannot be skipped.', spec->>'title' using errcode = '22023';
    end if;
    if spec->>'kind' = 'decision'
       and (p_choice is null or not (coalesce(spec->'options', '[]'::jsonb) ? p_choice)) then
        raise exception 'Choose one of the answers offered for "%".', spec->>'title' using errcode = '22023';
    end if;
    if p_choice is not null and spec->>'kind' <> 'decision'
       and not (coalesce(spec->'options', '[]'::jsonb) ? p_choice) then
        raise exception 'That is not one of the answers offered for "%".', spec->>'title' using errcode = '22023';
    end if;
    select * into prior from soc.playbook_steps s where s.run_id = p_run and s.step_id = p_step;
    if found and prior.actor_id <> soc.actor() and not soc.can_admin(run.workspace_id) then
        raise exception 'Another analyst recorded this step; only they or an owner can change it.' using errcode = '22023';
    end if;
    insert into soc.playbook_steps(run_id, step_id, actor_id, outcome, choice, note, evidence, happened_at)
    values (p_run, p_step, soc.actor(), p_outcome, p_choice, p_note, coalesce(p_evidence, '{}'::jsonb), stamp)
    on conflict (run_id, step_id) do update
        set actor_id = excluded.actor_id, outcome = excluded.outcome, choice = excluded.choice,
            note = excluded.note, evidence = excluded.evidence, happened_at = excluded.happened_at;
    return stamp;
end;
$$;

revoke all on function soc.start_playbook(uuid,text,integer,jsonb),
    soc.record_playbook_step(uuid,text,text,text,text,jsonb) from public;
grant execute on function soc.start_playbook(uuid,text,integer,jsonb),
    soc.record_playbook_step(uuid,text,text,text,text,jsonb) to soc_runtime;

-- Closing a case: disposition, a written reason, and no required step left open.
create function soc.case_close_guard() returns trigger language plpgsql security definer set search_path = '' as $$
declare
    run soc.playbook_runs;
    missing integer;
begin
    if new.status = 'closed' then
        if new.disposition is null then
            raise exception 'A closed case needs a disposition: true positive, false positive or benign.' using errcode = '22023';
        end if;
        if length(coalesce(new.close_reason, '')) < 40 then
            raise exception 'A closed case needs a written reason of at least 40 characters.' using errcode = '22023';
        end if;
        select * into run from soc.playbook_runs r where r.case_id = new.id;
        if found then
            select count(*) into missing
            from jsonb_array_elements(run.steps) s
            where coalesce((s.value->>'required')::boolean, true)
              and not exists (select 1 from soc.playbook_steps p
                              where p.run_id = run.id and p.step_id = s.value->>'id' and p.outcome = 'done');
            if missing > 0 then
                raise exception 'The playbook still has % required step(s) open on this case.', missing using errcode = '22023';
            end if;
        end if;
    elsif old.status = 'closed' and new.status <> 'closed' then
        -- Reopening clears the closing record rather than leaving a stale one.
        new.disposition := null;
        new.close_reason := null;
    end if;
    return new;
end;
$$;
create trigger case_close_guard before update on soc.cases
    for each row execute function soc.case_close_guard();

-- The audit chain now records the close, with its reason, and every playbook
-- action. Replaces the 004 version of the same function.
create or replace function soc.audit_case_write() returns trigger language plpgsql
security definer set search_path = '' as $$
begin
    if TG_OP = 'INSERT' then
        perform soc.audit_append(new.workspace_id, soc.actor(), 'case.created',
            jsonb_build_object('case', new.id, 'tool', new.tool, 'title', new.title));
    elsif (old.status, old.assignee_id, old.disposition, old.close_reason)
          is distinct from (new.status, new.assignee_id, new.disposition, new.close_reason) then
        perform soc.audit_append(new.workspace_id, soc.actor(),
            case when new.status = 'closed' then 'case.closed' else 'case.updated' end,
            jsonb_build_object('case', new.id,
                'status_from', old.status, 'status_to', new.status,
                'assignee_from', old.assignee_id, 'assignee_to', new.assignee_id,
                'disposition', new.disposition, 'reason', new.close_reason));
    end if;
    return null;
end;
$$;

create function soc.audit_playbook() returns trigger language plpgsql security definer set search_path = '' as $$
declare
    wid uuid;
begin
    if TG_TABLE_NAME = 'playbook_runs' then
        perform soc.audit_append(new.workspace_id, soc.actor(), 'playbook.started',
            jsonb_build_object('case', new.case_id, 'playbook', new.playbook_id, 'version', new.playbook_version));
    else
        select r.workspace_id into wid from soc.playbook_runs r where r.id = new.run_id;
        perform soc.audit_append(wid, soc.actor(), 'playbook.step',
            jsonb_build_object('run', new.run_id, 'step', new.step_id,
                               'outcome', new.outcome, 'choice', new.choice));
    end if;
    return null;
end;
$$;
revoke all on function soc.audit_playbook() from public;
create trigger run_audit after insert on soc.playbook_runs for each row execute function soc.audit_playbook();
create trigger step_audit after insert or update on soc.playbook_steps for each row execute function soc.audit_playbook();
commit;
