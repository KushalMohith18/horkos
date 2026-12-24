-- Usernames and emails are unique ignoring case, across companies. schema.sql runs only on an empty data directory,
-- so databases created before this change get it here. Re-runnable; the same definitions are in schema.sql.
ALTER TABLE admin_users DROP CONSTRAINT IF EXISTS admin_users_username_key;
CREATE UNIQUE INDEX IF NOT EXISTS admin_users_username_ci ON admin_users (lower(username));
ALTER TABLE app_users DROP CONSTRAINT IF EXISTS app_users_email_key;
CREATE UNIQUE INDEX IF NOT EXISTS app_users_email_ci ON app_users (lower(email));

CREATE OR REPLACE FUNCTION company_for_email(p_email text) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT min(company) FROM app_users WHERE lower(email) = lower(p_email) HAVING count(*) = 1
$$;

CREATE OR REPLACE FUNCTION company_for_username(p_username text) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT min(company) FROM admin_users WHERE lower(username) = lower(p_username) HAVING count(*) = 1
$$;
