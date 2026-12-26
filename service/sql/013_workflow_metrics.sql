begin;
set local lock_timeout = '5s';

-- Workflow metrics, reconstructed from the audit chain.
--
-- Nothing here reads a counter or a cached total. Every figure is computed from
-- soc.audit_chain, so any of them can be recomputed from the same rows the chain
-- records: a case opens at its case.created entry, its first analyst action is the
-- first entry for that case after the creation, and it closes at its first
-- case.closed entry. Playbook step entries carry the run rather than the case, so
-- the run resolves to its case here; without that, recording a step would not
-- count as working a case.
--
-- The population is the cases that exist now. The chain outlives a deleted case,
-- and counting a case nobody can open any more would inflate every denominator.
--
-- A median over four cases is a number, not a measurement. The function therefore
-- withholds the figure and reports the state instead: 'none' when there is nothing
-- to measure, 'small_sample' when the sample is below the rule, 'ok' when the
-- figure is shown, and a withheld figure is null in the answer rather than a number
-- a client could print. The rule travels in the answer so a reader does not have to
-- take it on trust, and so the page cannot disagree with the database about it.
create or replace function soc.workflow_case_times(p_workspace uuid)
returns table (case_id uuid, source text, opened_at timestamptz, first_action_at timestamptz,
               closed_at timestamptz, status text, reopened boolean, action_seconds bigint,
               close_seconds bigint, age_seconds bigint)
language sql stable security invoker set search_path = '' as $$
    with entries as (
        select a.seq, a.action, a.happened_at, a.payload,
               coalesce((a.payload->>'case')::uuid,
                        (select r.case_id from soc.playbook_runs r
                          where r.id = (a.payload->>'run')::uuid)) as case_id
          from soc.audit_chain a
         where a.workspace_id = p_workspace
    ),
    existing as (
        select k.id from soc.cases k where k.workspace_id = p_workspace
    ),
    per_case as (
        select e.case_id,
               min(e.happened_at) filter (where e.action = 'case.created') as opened_at,
               coalesce(max(case when e.action = 'case.created'
                                 then coalesce(e.payload->>'source', 'upload') end), 'upload') as source,
               min(e.happened_at) filter (where e.action <> 'case.created') as first_action_at,
               min(e.happened_at) filter (where e.action = 'case.closed') as closed_at,
               bool_or(e.action = 'case.updated'
                       and e.payload->>'status_from' = 'closed'
                       and coalesce(e.payload->>'status_to', '') <> 'closed') as reopened,
               (array_agg(coalesce(e.payload->>'status_to', 'open') order by e.seq desc)
                    filter (where e.action in ('case.created','case.updated','case.closed')))[1] as status
          from entries e
          join existing x on x.id = e.case_id
         group by e.case_id
    )
    select p.case_id, p.source, p.opened_at, p.first_action_at, p.closed_at,
           coalesce(p.status, 'open'),
           coalesce(p.reopened, false),
           round(extract(epoch from p.first_action_at - p.opened_at))::bigint,
           round(extract(epoch from p.closed_at - p.opened_at))::bigint,
           round(extract(epoch from now() - p.opened_at))::bigint
      from per_case p
$$;
revoke all on function soc.workflow_case_times(uuid) from public;
grant execute on function soc.workflow_case_times(uuid) to soc_runtime;

create or replace function soc.workflow_metrics(p_workspace uuid)
returns jsonb language sql stable security invoker set search_path = '' as $$
    with times as (
        select * from soc.workflow_case_times(p_workspace)
    ),
    ingested as (
        select * from times where source = 'ingest'
    ),
    closed as (
        select * from times where closed_at is not null
    ),
    open_cases as (
        select * from times where status <> 'closed'
    ),
    mtta as (
        select count(*) as n,
               count(first_action_at) as answered,
               count(*) - count(first_action_at) as waiting,
               percentile_cont(0.5) within group (order by action_seconds)
                   filter (where first_action_at is not null) as median_seconds,
               max(age_seconds) filter (where first_action_at is null) as oldest_waiting_seconds
          from ingested
    ),
    time_to_close as (
        select count(*) as n,
               percentile_cont(0.5) within group (order by close_seconds) as median_seconds
          from closed
    ),
    queue as (
        select count(*) as n,
               percentile_cont(0.5) within group (order by age_seconds) as median_seconds,
               max(age_seconds) as oldest_seconds
          from open_cases
    ),
    reopened as (
        select (select count(*) from closed) as n_closed,
               (select count(*) from closed where reopened) as n_reopened
    )
    select jsonb_build_object(
        'workspace', p_workspace,
        'computed_at', now(),
        'sample_rule', jsonb_build_object('median_min_n', 5, 'rate_min_n', 10),
        'cases', jsonb_build_object(
            'total', (select count(*) from times),
            'open', (select count(*) from open_cases),
            'closed', (select count(*) from closed),
            'ingested', (select count(*) from ingested),
            'uploaded', (select count(*) from times where source <> 'ingest')),
        'mtta', jsonb_build_object(
            'scope', 'cases that arrived by ingest',
            'n', m.n,
            'answered', m.answered,
            'waiting', m.waiting,
            'median_seconds', case when m.answered >= 5 then round(m.median_seconds)::bigint end,
            'oldest_waiting_seconds', round(m.oldest_waiting_seconds)::bigint,
            'state', case when m.n = 0 then 'none'
                          when m.answered = 0 then 'waiting'
                          when m.answered < 5 then 'small_sample'
                          else 'ok' end),
        'time_to_close', jsonb_build_object(
            'n', t.n,
            'median_seconds', case when t.n >= 5 then round(t.median_seconds)::bigint end,
            'state', case when t.n = 0 then 'none'
                          when t.n < 5 then 'small_sample'
                          else 'ok' end),
        'queue_age', jsonb_build_object(
            'n', q.n,
            'median_seconds', case when q.n >= 5 then round(q.median_seconds)::bigint end,
            'oldest_seconds', q.oldest_seconds,
            'state', case when q.n = 0 then 'none'
                          when q.n < 5 then 'small_sample'
                          else 'ok' end),
        'reopened', jsonb_build_object(
            'closed', r.n_closed,
            'reopened', r.n_reopened,
            'rate', case when r.n_closed >= 10
                         then round(r.n_reopened::numeric / r.n_closed, 3) end,
            'state', case when r.n_closed = 0 then 'none'
                          when r.n_closed < 10 then 'small_sample'
                          else 'ok' end))
      from mtta m, time_to_close t, queue q, reopened r
$$;
revoke all on function soc.workflow_metrics(uuid) from public;
grant execute on function soc.workflow_metrics(uuid) to soc_runtime;

commit;
