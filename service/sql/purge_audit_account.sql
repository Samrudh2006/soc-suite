-- Purge the backend-audit verification account and everything it created.
--
-- Measured from the database at 00:32 IST on 26 Dec 2026, after the stranger walkthrough
-- account was purged:
--   workspace b9add6ab-87e7-4504-a293-f98429e84f28 "Workspace for audit.20261225191749@example.com"
--   1 member, 3 cases (one per analyzer), 61 audit entries, 0 playbook runs.
--   Cases: 283863e5-93aa-4cbe-b9ff-4c7a4858f1dc (phishscope),
--          64670bf7-da6a-4654-88a4-a821e59a0e6b (loghawk),
--          e0e5adc5-b33e-44e6-9e10-c31bdc7cc983 (beaconhunter).
--   It is our own verification account from the backend-audit round, not a person's: an
--   @example.com owner with one test case per analyzer. It is the last workspace in the
--   database, so after this the product has no accounts and no cases, which is the point.
--
-- Same order and the same reasons as purge_stranger_account.sql: the foreign keys from
-- soc.cases, soc.query_rows and soc.members to the workspace are NO ACTION, so the
-- workspace cannot be deleted while any of those rows exist. Query rows, then cases, then
-- members, then the workspace, then the auth user. Deleting the cases cascades the runs,
-- their steps, the case events, the entity rows and the case-linked query rows; deleting
-- the workspace cascades the audit chain, the audit head, the intel cache, the idempotency
-- rows and the workspace-wide entity rows.
--
-- Every step prints the count it removed, and the last select prints what is left, so the
-- before and after can be compared against the numbers above.

begin;
set local lock_timeout = '5s';

create temp table doomed on commit drop as
select w.id as workspace_id, u.id as user_id
from soc.workspaces w
join soc.members m on m.workspace_id = w.id
join auth.users u on u.id = m.user_id
where u.email = 'audit.20261225191749@example.com';

select (select count(*) from doomed) as members_found,
       (select count(*) from soc.cases where workspace_id in (select workspace_id from doomed)) as cases_before,
       (select count(*) from soc.playbook_runs where workspace_id in (select workspace_id from doomed)) as runs_before,
       (select count(*) from soc.playbook_steps p
          join soc.playbook_runs r on r.id = p.run_id
         where r.workspace_id in (select workspace_id from doomed)) as steps_before,
       (select count(*) from soc.audit_chain where workspace_id in (select workspace_id from doomed)) as audit_before,
       (select count(*) from soc.entity_events where workspace_id in (select workspace_id from doomed)) as entity_before,
       (select count(*) from soc.query_rows where workspace_id in (select workspace_id from doomed)) as queries_before,
       (select count(*) from soc.intel_cache where workspace_id in (select workspace_id from doomed)) as intel_before;

-- 1. Saved queries, case-linked or not: both point at the workspace, and the ones with no
--    case would otherwise block the workspace delete in step 4.
with gone as (
    delete from soc.query_rows where workspace_id in (select workspace_id from doomed) returning 1
)
select count(*) as query_rows_deleted from gone;

-- 2. The cases. Runs, steps, case events, entity rows and case-linked query rows follow.
with gone as (
    delete from soc.cases where workspace_id in (select workspace_id from doomed) returning 1
)
select count(*) as cases_deleted from gone;

-- 3. The membership, which the workspace delete would otherwise be refused by.
with gone as (
    delete from soc.members where workspace_id in (select workspace_id from doomed) returning 1
)
select count(*) as members_deleted from gone;

-- 4. The workspace. Audit chain, audit head, intel cache, idempotency and workspace-wide
--    entity rows cascade from here.
with gone as (
    delete from soc.workspaces where id in (select workspace_id from doomed) returning 1
)
select count(*) as workspaces_deleted from gone;

-- 5. The auth user last: soc.cases.created_by and soc.members.user_id are NO ACTION, and
--    both are already gone by now.
with gone as (
    delete from auth.users where email = 'audit.20261225191749@example.com' returning 1
)
select count(*) as auth_users_deleted from gone;

select (select count(*) from soc.workspaces where id = 'b9add6ab-87e7-4504-a293-f98429e84f28') as workspace_left,
       (select count(*) from soc.cases where workspace_id = 'b9add6ab-87e7-4504-a293-f98429e84f28') as cases_left,
       (select count(*) from soc.cases where id in ('283863e5-93aa-4cbe-b9ff-4c7a4858f1dc',
                                                   '64670bf7-da6a-4654-88a4-a821e59a0e6b',
                                                   'e0e5adc5-b33e-44e6-9e10-c31bdc7cc983')) as named_cases_left,
       (select count(*) from soc.audit_chain where workspace_id = 'b9add6ab-87e7-4504-a293-f98429e84f28') as audit_left,
       (select count(*) from auth.users where email = 'audit.20261225191749@example.com') as user_left;
commit;
