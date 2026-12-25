-- Ticket #238: row-level security on accounts. A company admin login sees and writes only its own company's accounts;
-- the API owner login sees all of them. account_company() gives the company before a login is chosen. schema.sql runs
-- only on an empty data directory, so databases created earlier get it here. Re-runnable; the same definitions are in schema.sql.
ALTER TABLE accounts ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS company_isolation ON accounts;
CREATE POLICY company_isolation ON accounts
  USING (company = horkos_login_company() OR horkos_login_api_owner())
  WITH CHECK (company = horkos_login_company() OR horkos_login_api_owner());
CREATE OR REPLACE FUNCTION account_company(p_username text) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT company FROM accounts WHERE username = p_username
$$;
REVOKE ALL ON FUNCTION account_company(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION account_company(text) TO horkos_admin;
