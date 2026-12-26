begin;
set local lock_timeout = '5s';

-- One entity, one timeline: the engine evidence and the work done around it.
--
-- The evidence rows already existed (007_entities.sql): every finding in a stored case
-- that names a host, user, address, domain or mailbox, with the time it happened, the
-- engine's raw time beside it and which clock that time came from.
--
-- What was missing is the workflow. A case event or a playbook step is recorded against
-- the case, not against an entity, so it can only join a timeline through the cases that
-- name the entity. That join is the honest one and it is done here, in one place: a
-- reader sees the work that surrounded the evidence, labelled with the case it belongs
-- to, and never a workflow row presented as if an engine had observed it.
--
-- Two things this function refuses to do quietly:
--   * a row whose time could not be read (an unreadable mail date) is kept and sorts
--     last, rather than being given a time it does not have;
--   * a time window drops those rows, because a row that cannot be placed cannot be
--     said to fall inside a window. The caller reports how many were dropped.
create or replace function soc.entity_timeline(
    p_workspace uuid, p_kind text, p_value text,
    p_from timestamptz default null, p_to timestamptz default null, p_source text default null)
returns table (at timestamptz, source text, entry text, case_id uuid, case_title text,
               case_status text, summary text, detail text, raw_time text, time_basis text,
               actor text, ordinal integer)
language sql stable security invoker set search_path = '' as $$
    with named_cases as (
        select e.case_id
          from soc.entity_events e
         where e.workspace_id = p_workspace and e.kind = p_kind
           and lower(e.value) = lower(p_value)
         group by e.case_id
    ),
    evidence as (
        select e.event_ts as at, e.tool as source, 'evidence'::text as entry,
               e.case_id, c.title as case_title, c.status as case_status,
               e.summary, e.finding_ref as detail, e.raw_time, e.time_basis,
               null::text as actor, e.ordinal
          from soc.entity_events e
          join soc.cases c on c.id = e.case_id
         where e.workspace_id = p_workspace and e.kind = p_kind
           and lower(e.value) = lower(p_value)
    ),
    chain as (
        select a.seq, a.action, a.actor, a.happened_at, a.payload, a.workspace_id,
               coalesce((a.payload->>'case')::uuid,
                        (select r.case_id from soc.playbook_runs r
                          where r.id = (a.payload->>'run')::uuid)) as case_id
          from soc.audit_chain a
         where a.workspace_id = p_workspace
    ),
    workflow as (
        select w.happened_at as at, 'workflow'::text as source, 'workflow'::text as entry,
               w.case_id, c.title as case_title, c.status as case_status,
               case w.action
                   when 'case.created' then 'Case opened'
                   when 'case.closed' then 'Case closed: ' || coalesce(w.payload->>'disposition', 'no disposition')
                   when 'case.updated' then
                       case when w.payload->>'status_from' = 'closed' then 'Case reopened'
                            when w.payload->>'status_from' is distinct from w.payload->>'status_to'
                                then 'Status ' || coalesce(w.payload->>'status_from', '?') || ' to '
                                     || coalesce(w.payload->>'status_to', '?')
                            when w.payload->>'assignee_from' is distinct from w.payload->>'assignee_to'
                                then 'Assignee changed'
                            else 'Case updated' end
                   when 'playbook.started' then 'Playbook started: ' || coalesce(w.payload->>'playbook', '?')
                   when 'playbook.step' then 'Step recorded: ' || coalesce(w.payload->>'step', '?')
                                                || coalesce(' (' || (w.payload->>'outcome') || ')', '')
                   when 'playbook.canceled' then 'Playbook run cancelled'
                   else w.action end as summary,
               w.action as detail,
               null::text as raw_time, null::text as time_basis,
               m.name as actor,
               null::integer as ordinal
          from chain w
          join named_cases n on n.case_id = w.case_id
          join soc.cases c on c.id = w.case_id
          left join soc.members m on m.workspace_id = w.workspace_id and m.user_id = w.actor
         where w.case_id is not null
    ),
    combined as (
        select * from evidence
        union all
        select * from workflow
    )
    select b.at, b.source, b.entry, b.case_id, b.case_title, b.case_status, b.summary,
           b.detail, b.raw_time, b.time_basis, b.actor, b.ordinal
      from combined b
     where (p_source is null or b.source = p_source)
       and (p_from is null or b.at >= p_from)
       and (p_to is null or b.at < p_to)
       and (coalesce(p_from, p_to) is null or b.at is not null)
     order by b.at nulls last, b.case_id, b.ordinal nulls first, b.detail
$$;
revoke all on function soc.entity_timeline(uuid, text, text, timestamptz, timestamptz, text) from public;
grant execute on function soc.entity_timeline(uuid, text, text, timestamptz, timestamptz, text) to soc_runtime;

-- How many rows the window dropped because they carry no readable time, so the page can
-- say so instead of quietly showing a shorter timeline.
create or replace function soc.entity_timeline_unplaced(p_workspace uuid, p_kind text, p_value text)
returns integer language sql stable security invoker set search_path = '' as $$
    select count(*)::integer
      from soc.entity_events e
     where e.workspace_id = p_workspace and e.kind = p_kind
       and lower(e.value) = lower(p_value) and e.event_ts is null
$$;
revoke all on function soc.entity_timeline_unplaced(uuid, text, text) from public;
grant execute on function soc.entity_timeline_unplaced(uuid, text, text) to soc_runtime;

commit;
