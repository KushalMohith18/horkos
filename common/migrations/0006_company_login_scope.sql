-- Ticket #118: company scope comes from the connected login (db_logins), not from session settings, and the record
-- writer has one trusted login. schema.sql runs only on an empty data directory, so databases created before this
-- change get it here. Re-runnable; the same definitions are in schema.sql. Login passwords and db_logins rows for
-- the gateway and admin logins are set by common/migrate.py (provision_logins).
CREATE TABLE IF NOT EXISTS db_logins (
  login text PRIMARY KEY,
  company text CHECK (company <> ''),
  api_owner boolean NOT NULL DEFAULT false,
  CHECK (NOT (api_owner AND company IS NOT NULL))
);
REVOKE ALL ON db_logins FROM PUBLIC;

CREATE OR REPLACE FUNCTION horkos_login_company() RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT company FROM db_logins WHERE login = session_user
$$;

CREATE OR REPLACE FUNCTION horkos_login_api_owner() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT coalesce((SELECT api_owner FROM db_logins WHERE login = session_user), false)
$$;

-- Earlier databases had one record writer login per company, with no row-level limit. It is removed: the writer is one login.
DO $$
DECLARE r record;
BEGIN
  FOR r IN SELECT rolname FROM pg_roles WHERE rolname LIKE 'horkos\_record\_writer\_%' LOOP
    EXECUTE format('ALTER ROLE %I NOLOGIN', r.rolname);
  END LOOP;
END $$;
DELETE FROM db_logins WHERE login LIKE 'horkos\_record\_writer\_%';

CREATE OR REPLACE FUNCTION append_audit(p_company text, p_actor text, p_action text, p_target text, p_detail jsonb)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp SET lock_timeout = '2s' AS $$
DECLARE
  v_prev bytea;
  v_id bigint;
  v_ts timestamptz := clock_timestamp();
  v_session_company text := NULLIF(horkos_login_company(), '');
BEGIN
  IF coalesce(p_actor, '') = '' OR coalesce(p_action, '') = '' OR coalesce(p_target, '') = '' THEN
    RAISE EXCEPTION 'audit entries need actor, action and target';
  END IF;
  IF v_session_company IS NOT NULL AND p_company IS DISTINCT FROM v_session_company THEN
    RAISE EXCEPTION 'audit company must match the session company';
  END IF;
  -- The one exception: the API owner login records a publish in each company it changed.
  IF pg_has_role(session_user, 'horkos_admin', 'MEMBER') AND (p_company IS DISTINCT FROM v_session_company
      OR (p_company IS NULL AND NOT horkos_login_api_owner()))
      AND NOT (horkos_login_api_owner() AND p_action = 'spec.publish') THEN
    RAISE EXCEPTION 'audit company must match the session company';
  END IF;
  LOCK TABLE audit_log IN EXCLUSIVE MODE;
  SELECT hash INTO v_prev FROM audit_log ORDER BY id DESC LIMIT 1;
  v_prev := COALESCE(v_prev, '\x'::bytea);
  v_id := nextval(pg_get_serial_sequence('audit_log', 'id'));
  INSERT INTO audit_log (id, ts, company, actor, action, target, detail, prev_hash, hash)
  VALUES (v_id, v_ts, p_company, p_actor, p_action, p_target, COALESCE(p_detail, '{}'::jsonb), v_prev,
          sha256(v_prev || convert_to(jsonb_build_array(v_id, extract(epoch FROM v_ts), p_company, p_actor, p_action,
                                                        p_target, COALESCE(p_detail, '{}'::jsonb))::text, 'UTF8')));
  RETURN v_id;
END $$;

ALTER TABLE access_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE object_owners ENABLE ROW LEVEL SECURITY;
ALTER TABLE share_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE claims ENABLE ROW LEVEL SECURITY;
ALTER TABLE events ENABLE ROW LEVEL SECURITY;
ALTER TABLE app_users ENABLE ROW LEVEL SECURITY;
ALTER TABLE revocations ENABLE ROW LEVEL SECURITY;
ALTER TABLE locks ENABLE ROW LEVEL SECURITY;
ALTER TABLE admin_users ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_log ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS company_isolation ON admin_users;
CREATE POLICY company_isolation ON admin_users
  USING (company = horkos_login_company() OR (company IS NULL AND horkos_login_api_owner()))
  WITH CHECK (company = horkos_login_company() OR (company IS NULL AND horkos_login_api_owner()));
DROP POLICY IF EXISTS company_isolation ON access_rules;
CREATE POLICY company_isolation ON access_rules
  USING (company = horkos_login_company()) WITH CHECK (company = horkos_login_company());
DROP POLICY IF EXISTS company_isolation ON object_owners;
CREATE POLICY company_isolation ON object_owners
  USING (company = horkos_login_company()) WITH CHECK (company = horkos_login_company());
DROP POLICY IF EXISTS company_isolation ON share_grants;
CREATE POLICY company_isolation ON share_grants
  USING (company = horkos_login_company()) WITH CHECK (company = horkos_login_company());
DROP POLICY IF EXISTS company_isolation ON claims;
CREATE POLICY company_isolation ON claims
  USING (company = horkos_login_company()) WITH CHECK (company = horkos_login_company());
DROP POLICY IF EXISTS company_isolation ON events;
CREATE POLICY company_isolation ON events
  USING (company = horkos_login_company()) WITH CHECK (company = horkos_login_company());
DROP POLICY IF EXISTS company_isolation ON app_users;
CREATE POLICY company_isolation ON app_users
  USING (company = horkos_login_company()) WITH CHECK (company = horkos_login_company());
DROP POLICY IF EXISTS company_isolation ON revocations;
CREATE POLICY company_isolation ON revocations
  USING (company = horkos_login_company()) WITH CHECK (company = horkos_login_company());
DROP POLICY IF EXISTS company_isolation ON locks;
CREATE POLICY company_isolation ON locks
  USING (company = horkos_login_company()) WITH CHECK (company = horkos_login_company());
DROP POLICY IF EXISTS company_isolation ON audit_log;
CREATE POLICY company_isolation ON audit_log FOR SELECT TO horkos_admin
  USING (company = horkos_login_company() OR (company IS NULL AND horkos_login_api_owner()));
DROP POLICY IF EXISTS owner_scope ON events;
CREATE POLICY owner_scope ON events FOR SELECT TO horkos_admin
  USING (company = horkos_login_company() OR (company IS NULL AND horkos_login_api_owner()));
-- Admin store tables (0002_admin_store.sql scoped them by a session setting, which any client can change).
DROP POLICY IF EXISTS company_isolation ON feedback;
CREATE POLICY company_isolation ON feedback
  USING (company = horkos_login_company()) WITH CHECK (company = horkos_login_company());
DROP POLICY IF EXISTS company_isolation ON company_mode;
CREATE POLICY company_isolation ON company_mode
  USING (company = horkos_login_company()) WITH CHECK (company = horkos_login_company());
DROP POLICY IF EXISTS company_isolation ON rules_state;
CREATE POLICY company_isolation ON rules_state
  USING (company = horkos_login_company()) WITH CHECK (company = horkos_login_company());
DROP POLICY IF EXISTS company_isolation ON access_rows;
CREATE POLICY company_isolation ON access_rows
  USING (company = horkos_login_company()) WITH CHECK (company = horkos_login_company());
DROP POLICY IF EXISTS company_isolation ON id_names;
CREATE POLICY company_isolation ON id_names
  USING (company = horkos_login_company()) WITH CHECK (company = horkos_login_company());
-- Publishing a specification is one transaction over every company, and only the API owner does it (D6). Its login gets
-- the rows a publish writes (access_rows, rules_state) and reads the ID names. No other table.
DROP POLICY IF EXISTS publisher ON access_rows;
CREATE POLICY publisher ON access_rows TO horkos_admin
  USING (horkos_login_api_owner()) WITH CHECK (horkos_login_api_owner());
DROP POLICY IF EXISTS publisher ON rules_state;
CREATE POLICY publisher ON rules_state TO horkos_admin
  USING (horkos_login_api_owner()) WITH CHECK (horkos_login_api_owner());
DROP POLICY IF EXISTS publisher ON id_names;
CREATE POLICY publisher ON id_names FOR SELECT TO horkos_admin USING (horkos_login_api_owner());
