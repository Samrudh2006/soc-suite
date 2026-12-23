begin;
set local lock_timeout = '5s';
-- A console case is keyed by the console's own finding key, so a decision made
-- in the browser lands on one row instead of a new case per click.
alter table soc.cases add column external_key text check (external_key is null or length(external_key) between 1 and 120);
create unique index cases_external_key on soc.cases (workspace_id, external_key) where external_key is not null;
grant insert (external_key) on soc.cases to soc_runtime;
commit;
