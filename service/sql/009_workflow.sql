begin;
set local lock_timeout = '5s';

-- A run can now end without being finished. Cancelling is a recorded act: who did it,
-- when, the step it stopped at, and why. Nothing is deleted, so a reader can see that a
-- playbook was started and dropped rather than pretend it was never there.
alter table soc.playbook_runs
    add column canceled_at timestamptz,
    add column canceled_by uuid,
    add column canceled_at_step text,
    add column cancel_note text;

create function soc.cancel_playbook(p_case uuid, p_note text)
returns timestamptz language plpgsql security definer set search_path = '' as $$
declare
    target soc.cases;
    run soc.playbook_runs;
    stopped_at text;
    stamp timestamptz := statement_timestamp();
begin
    select * into target from soc.cases c where c.id = p_case;
    if not found then
        raise exception 'Case not found.' using errcode = '42501';
    end if;
    if not soc.can_write(target.workspace_id) then
        raise exception 'This account cannot write in that workspace.' using errcode = '42501';
    end if;
    if length(coalesce(p_note, '')) < 15 then
        raise exception 'Cancelling a run needs a note of at least 15 characters: it is the record of why.' using errcode = '22023';
    end if;
    select * into run from soc.playbook_runs r where r.case_id = p_case for update;
    if not found then
        raise exception 'This case has no playbook run to cancel.' using errcode = '22023';
    end if;
    if run.canceled_at is not null then
        raise exception 'This run was already cancelled.' using errcode = '22023';
    end if;
    -- The step it stopped at: the first required step with nothing recorded against it.
    select s.value->>'id' into stopped_at
    from jsonb_array_elements(run.steps) with ordinality as s(value, position)
    where coalesce((s.value->>'required')::boolean, true)
      and not exists (select 1 from soc.playbook_steps p
                      where p.run_id = run.id and p.step_id = s.value->>'id' and p.outcome = 'done')
    order by s.position
    limit 1;
    update soc.playbook_runs
       set canceled_at = stamp, canceled_by = soc.actor(), canceled_at_step = stopped_at,
           cancel_note = left(p_note, 2000)
     where id = run.id;
    perform soc.audit_append(run.workspace_id, soc.actor(), 'playbook.canceled',
        jsonb_build_object('case', p_case, 'playbook', run.playbook_id, 'run', run.id,
                           'stopped_at', stopped_at, 'note', left(p_note, 2000)));
    return stamp;
end;
$$;
revoke all on function soc.cancel_playbook(uuid,text) from public;
grant execute on function soc.cancel_playbook(uuid,text) to soc_runtime;

-- Closing no longer requires every step to be done. It requires what it always
-- required - a disposition and a written reason - and it now records the steps that
-- were still open, so an unfinished run is part of the close record instead of being
-- either a wall or a silence.
create or replace function soc.case_close_guard() returns trigger language plpgsql security definer set search_path = '' as $$
begin
    if new.status = 'closed' then
        if new.disposition is null then
            raise exception 'A closed case needs a disposition: true positive, false positive or benign.' using errcode = '22023';
        end if;
        if length(coalesce(new.close_reason, '')) < 40 then
            raise exception 'A closed case needs a written reason of at least 40 characters.' using errcode = '22023';
        end if;
    elsif old.status = 'closed' and new.status <> 'closed' then
        -- Reopening clears the closing record rather than leaving a stale one.
        new.disposition := null;
        new.close_reason := null;
    end if;
    return new;
end;
$$;

-- The close entry now carries the open steps and whether the run was cancelled, so the
-- audit chain says what state the work was in when the decision was made.
create or replace function soc.audit_case_write() returns trigger language plpgsql
security definer set search_path = '' as $$
declare
    run soc.playbook_runs;
    open_steps text[];
begin
    if TG_OP = 'INSERT' then
        perform soc.audit_append(new.workspace_id, soc.actor(), 'case.created',
            jsonb_build_object('case', new.id, 'tool', new.tool, 'title', new.title));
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
                'playbook_canceled', coalesce(run.canceled_at is not null, false)));
    end if;
    return null;
end;
$$;
commit;
