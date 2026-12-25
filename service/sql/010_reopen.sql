begin;
set local lock_timeout = '5s';

-- A correction has to be readable on the case itself, not only in the chain.
--
-- Reopening used to clear the disposition and the close reason, which left an open case
-- with no trace on it of the decision it had carried. These three columns keep that trace
-- where a reviewer looks: what the last decision was, why, and why it was undone.
alter table soc.cases
    add column reopen_reason text check (reopen_reason is null or length(reopen_reason) between 15 and 2000),
    add column previous_disposition text check (previous_disposition is null
        or previous_disposition in ('true_positive', 'false_positive', 'benign')),
    add column previous_close_reason text;

-- Every one of them is nullable and no row needs a backfill: an existing open case simply
-- has no previous decision, and an existing closed case keeps its current one until it is
-- reopened for the first time.
grant update (reopen_reason, previous_disposition, previous_close_reason) on soc.cases to soc_runtime;

create or replace function soc.case_close_guard() returns trigger language plpgsql
security definer set search_path = '' as $$
begin
    if new.status = 'closed' then
        if new.disposition is null then
            raise exception 'A closed case needs a disposition: true positive, false positive or benign.' using errcode = '22023';
        end if;
        if length(coalesce(new.close_reason, '')) < 40 then
            raise exception 'A closed case needs a written reason of at least 40 characters.' using errcode = '22023';
        end if;
        -- A fresh close starts with no correction history.
        new.reopen_reason := null;
    elsif old.status = 'closed' and new.status <> 'closed' then
        -- Reopening keeps the decision visible instead of clearing it. The requirement
        -- that a reopen carries a reason of its own is migration 011, because it has to
        -- land after the code that sends one; this migration only has to be safe first.
        new.previous_disposition := old.disposition;
        new.previous_close_reason := old.close_reason;
        new.disposition := null;
        new.close_reason := null;
    end if;
    return new;
end;
$$;

-- The chain now says why a decision was undone, and what it was.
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
                'playbook_canceled', coalesce(run.canceled_at is not null, false),
                'reopen_reason', new.reopen_reason,
                'previous_disposition', new.previous_disposition,
                'previous_close_reason', new.previous_close_reason));
    end if;
    return null;
end;
$$;
commit;
