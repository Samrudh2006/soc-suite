-- Purge the throwaway integrations workspace and everything it created.
--
-- Created on 27 Dec 2026 to take the outside-sources screenshot on the deployed build,
-- signed up as samrudhdwivedula12+socintel@gmail.com: one workspace
-- 8288b207-7516-4832-8cbd-d4ade69f9c8f, one member, one case from the app's own bundled
-- sample email (the demo-case route), its case events, the intel cache rows the lookups
-- wrote and the audit entries. No hand-written data went in.
--
-- Same order and the same reason as purge_stranger_account.sql: cases, members and
-- workspace are NO ACTION, so the workspace cannot go before them. Every step prints the
-- count it removed and the last select prints what is left.

begin;
set local lock_timeout = '5s';

create temp table doomed on commit drop as
select w.id as workspace_id, u.id as user_id
from soc.workspaces w
join soc.members m on m.workspace_id = w.id
join auth.users u on u.id = m.user_id
where u.email = 'samrudhdwivedula12+socintel@gmail.com';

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
    delete from auth.users where email = 'samrudhdwivedula12+socintel@gmail.com' returning 1
)
select count(*) as auth_users_deleted from gone;

select (select count(*) from soc.workspaces where id = '8288b207-7516-4832-8cbd-d4ade69f9c8f') as workspace_left,
       (select count(*) from soc.cases where workspace_id = '8288b207-7516-4832-8cbd-d4ade69f9c8f') as cases_left,
       (select count(*) from soc.audit_chain where workspace_id = '8288b207-7516-4832-8cbd-d4ade69f9c8f') as audit_left,
       (select count(*) from auth.users where email = 'samrudhdwivedula12+socintel@gmail.com') as user_left;
commit;
