-- An active red-team run is started by an administrator, or by an API token with the run scope
-- that one owns. No token can hold the admin scope; import, release and telemetry tokens do not
-- count. The scanner sends the traffic later and cannot read accounts or api_tokens.
-- This function answers one question for it, and returns nothing else: may the requester of a
-- run still run active tests? The admission gate asks it for every request, so revoking the
-- token, or disabling or demoting its owner, stops a queued or running run at its next request.
create function redteam_requester_active(requester_account uuid, requester_token uuid)
returns boolean
language sql
stable
security definer
set search_path = pg_catalog
as $$
  select requester_account is not null
    and exists (
      select 1 from public.accounts
      where id = requester_account and role = 'admin' and disabled_at is null
    )
    and (
      requester_token is null
      or exists (
        select 1 from public.api_tokens
        where id = requester_token
          and owner_account_id = requester_account
          and revoked_at is null
          and expires_at > now()
          and 'run' = any (scopes)
          and ci is null
          and collector is null
      )
    );
$$;
revoke all on function redteam_requester_active(uuid, uuid) from public;
grant execute on function redteam_requester_active(uuid, uuid) to panoptes_scanner;
