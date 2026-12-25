begin;
set local lock_timeout = '5s';

-- The second half of the reopen rule, and it lands after the code that sends the reason.
--
-- 010 gave a reopened case a place to keep the decision it replaced. This makes the
-- reason mandatory: a correction is a decision too, and "why" is the part a reviewer
-- needs. It is a separate migration on purpose, because the requirement is only safe
-- once the panel and the console API both send reopen_reason; applied before that, it
-- would refuse every reopen instead of recording one.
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
        new.reopen_reason := null;
    elsif old.status = 'closed' and new.status <> 'closed' then
        if length(coalesce(new.reopen_reason, '')) < 15 then
            raise exception 'Reopening a closed case needs a written reason of at least 15 characters: it is the record of why the decision changed.' using errcode = '22023';
        end if;
        new.previous_disposition := old.disposition;
        new.previous_close_reason := old.close_reason;
        new.disposition := null;
        new.close_reason := null;
    end if;
    return new;
end;
$$;
commit;
