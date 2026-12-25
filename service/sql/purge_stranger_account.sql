-- Purge the stranger walkthrough account and everything it created.
--
-- Measured before the purge, from the API at 21:13 IST on 25 Dec 2026, signed in as the
-- account itself:
--   workspace 86048bd5-50b9-4580-b188-52ec2c304e85 "Workspace for stranger.20261225@example.com"
--   1 member, 1 case (ba91c2e2-b99d-4358-a7b7-0194c17af29f), 10 audit entries,
--   1 playbook run (phishing-triage) with 6 steps recorded, case status open.
--   (After the workflow proof at 21:18 IST the same workspace also holds a second case,
--   a5318cbe-0b91-481c-a1ce-6cc3daeed86a, closed, with a cancelled run.)
--
-- Run as database owner in one transaction. The order below is the order the foreign keys
-- allow, and it is the whole point of this file:
--   soc.cases.workspace_id, soc.query_rows.workspace_id and soc.members.workspace_id are
--   NO ACTION, so the workspace cannot be deleted while any of those rows exist. Deleting
--   the workspace first (as an earlier version of this script did) fails and changes
--   nothing. So: query rows, then cases, then members, then the workspace, then the auth
--   user. Deleting the cases cascades the runs, their steps, the case events, the entity
--   rows and the case-linked query rows; deleting the workspace cascades the audit chain,
--   the audit head, the intel cache, the idempotency rows and the workspace-wide entity
--   rows.
--
-- A query row that carries the workspace id but no case would block the workspace delete
-- on its own, so it is deleted explicitly in step 1 with the rest of that workspace's
-- query rows, and the comment says why rather than leaving a silent gap.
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
where u.email = 'stranger.20261225@example.com';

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
    delete from auth.users where email = 'stranger.20261225@example.com' returning 1
)
select count(*) as auth_users_deleted from gone;

select (select count(*) from soc.workspaces where id = '86048bd5-50b9-4580-b188-52ec2c304e85') as workspace_left,
       (select count(*) from soc.cases where workspace_id = '86048bd5-50b9-4580-b188-52ec2c304e85') as cases_left,
       (select count(*) from soc.audit_chain where workspace_id = '86048bd5-50b9-4580-b188-52ec2c304e85') as audit_left,
       (select count(*) from auth.users where email = 'stranger.20261225@example.com') as user_left;
commit;
