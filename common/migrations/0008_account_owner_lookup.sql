-- Ticket #238: a sign-in name that is an API owner account gets the API owner login, and no other unknown name does.
-- account_is_owner() tells the admin service which accounts are API owners before any login is chosen. Re-runnable;
-- the same definition is in schema.sql.
CREATE OR REPLACE FUNCTION account_is_owner(p_username text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT coalesce((SELECT role = 'api_owner' FROM accounts WHERE username = p_username), false)
$$;
REVOKE ALL ON FUNCTION account_is_owner(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION account_is_owner(text) TO horkos_admin;
