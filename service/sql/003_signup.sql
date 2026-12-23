begin;
set local lock_timeout = '5s';

-- Sign-in audit: who tried, from where, and whether it worked.
create table soc.sign_in_events (
    id bigint generated always as identity primary key,
    email text not null check (length(email) between 3 and 254),
    user_id uuid,
    outcome text not null check (outcome in ('success','failed','rate_limited')),
    client text not null check (length(client) between 1 and 64),
    happened_at timestamptz not null default statement_timestamp()
);
create index on soc.sign_in_events (happened_at desc);
create index on soc.sign_in_events (email, happened_at desc);
alter table soc.sign_in_events enable row level security;
-- No policy at all: no API role can read it. Only the definer functions below write it.
revoke all on soc.sign_in_events from public;

create function soc.record_sign_in(addr text, who text, actor uuid, result text, client_ip text)
returns void language plpgsql security definer set search_path = '' as $$
begin
    insert into soc.sign_in_events(email, user_id, outcome, client)
    values (left(coalesce(who, ''), 254), actor, result, left(coalesce(client_ip, addr, 'unknown'), 64));
end;
$$;
revoke all on function soc.record_sign_in(text,text,uuid,text,text) from public;
grant execute on function soc.record_sign_in(text,text,uuid,text,text) to soc_runtime;

-- Self-serve registration. Runs as the owner so it can create the Auth row,
-- the workspace and the membership in one transaction. Every rule is checked
-- here, not only in the app.
create function soc.register_account(addr text, secret text, display_name text)
returns table (user_id uuid, workspace_id uuid)
language plpgsql security definer set search_path = '' as $$
declare
    new_user uuid := gen_random_uuid();
    new_workspace uuid := gen_random_uuid();
    cleaned text := lower(btrim(coalesce(addr, '')));
    weak text[] := array['password','password1','password123','123456789012','qwertyuiop12',
                         'letmein12345','admin1234567','welcome12345','changeme1234','iloveyou1234'];
begin
    if cleaned !~ '^[a-z0-9._%+-]{1,64}@[a-z0-9.-]{1,190}\.[a-z]{2,24}$' then
        raise exception 'Enter a valid email address.' using errcode = '22023';
    end if;
    if exists (select 1 from auth.users u where lower(u.email) = cleaned) then
        raise exception 'An account with this email already exists.' using errcode = '23505';
    end if;
    if length(coalesce(secret, '')) < 12 or length(secret) > 72
       or secret !~ '[A-Za-z]' or secret !~ '[0-9]' or lower(secret) = any (weak) then
        raise exception 'Use a password of at least 12 characters with a letter and a number.' using errcode = '22023';
    end if;

    insert into auth.users(instance_id, id, aud, role, email, encrypted_password, email_confirmed_at,
        created_at, updated_at, raw_app_meta_data, raw_user_meta_data, confirmation_token, recovery_token,
        email_change, email_change_token_new, email_change_token_current, phone_change, phone_change_token,
        reauthentication_token)
    values ('00000000-0000-0000-0000-000000000000', new_user, 'authenticated', 'authenticated', cleaned,
        extensions.crypt(secret, extensions.gen_salt('bf')), statement_timestamp(), statement_timestamp(),
        statement_timestamp(), '{"provider":"email","providers":["email"]}'::jsonb,
        jsonb_build_object('display_name', left(coalesce(display_name, ''), 80)),
        '', '', '', '', '', '', '', '');
    insert into auth.identities(id, user_id, provider_id, provider, identity_data,
        last_sign_in_at, created_at, updated_at)
    values (gen_random_uuid(), new_user, new_user::text, 'email',
        jsonb_build_object('sub', new_user::text, 'email', cleaned, 'email_verified', false),
        statement_timestamp(), statement_timestamp(), statement_timestamp());

    insert into soc.workspaces(id, name) values (new_workspace, left('Workspace for ' || cleaned, 100));
    insert into soc.members(workspace_id, user_id, name)
    values (new_workspace, new_user, left(coalesce(nullif(btrim(display_name), ''), split_part(cleaned, '@', 1)), 80));
    return query select new_user, new_workspace;
end;
$$;
revoke all on function soc.register_account(text,text,text) from public;
grant execute on function soc.register_account(text,text,text) to soc_runtime;
commit;
