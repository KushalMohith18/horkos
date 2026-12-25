-- Horkos records database (PostgreSQL). Run once by the table owner (migration role), never by a service.
-- Roles are created without login. Login secrets come from secret files (common/init_secrets.py), not from this file.
-- Gateway and admin logins (<role>_<company>) and the API owner login are created by common/pg_init.sh and mapped in db_logins.
-- Limit: the record writer (horkos_record_writer) is one trusted login with no company. It reads every company's events
-- and audit entries and may name any company in an audit entry. Its compromise exposes all companies. Row-level security
-- protects against a bug or a mis-bound session in a service, not against a compromised service.
-- The gateway holds every company's gateway login and the admin service every admin login, so the same applies to them:
-- the per-company logins stop a switch inside one session (for example SQL injection), not a compromised process.
-- Limit (accounts and admin_users, #238): row-level security keeps a company admin login to its own accounts, and only
-- the API owner login sees or changes API owner accounts. A login can still change its own company's credentials, MFA
-- and sessions. company_for_username() and account_company() return the company of any username to any admin login.
-- Re-runnable: IF NOT EXISTS, OR REPLACE and DROP ... IF EXISTS everywhere.
-- One transaction: a failure part-way leaves no tables, not a partial schema.
BEGIN;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'horkos_gateway') THEN CREATE ROLE horkos_gateway NOLOGIN; END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'horkos_record_writer') THEN CREATE ROLE horkos_record_writer NOLOGIN; END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'horkos_admin') THEN CREATE ROLE horkos_admin NOLOGIN; END IF;
END $$;

CREATE TABLE IF NOT EXISTS api_specs (
  id bigserial PRIMARY KEY,
  version text NOT NULL,
  uploaded_file bytea NOT NULL,
  uploaded_by text NOT NULL,
  uploaded_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS access_rules (
  id bigserial PRIMARY KEY,
  company text NOT NULL CHECK (company <> ''),
  operation text NOT NULL,
  roles text[] NOT NULL,
  object_identifiers jsonb NOT NULL DEFAULT '[]',
  admin_any_object boolean NOT NULL DEFAULT false,
  sensitivity text NOT NULL,
  previous_step text,
  rate_limit_per_min integer NOT NULL CHECK (rate_limit_per_min >= 0),
  approved boolean NOT NULL DEFAULT false,
  version integer NOT NULL DEFAULT 1,
  UNIQUE (company, operation)
);

-- Keyed by company too: another company's id can neither collide with this one nor reveal that it exists.
CREATE TABLE IF NOT EXISTS object_owners (
  api text NOT NULL,
  type text NOT NULL,
  id text NOT NULL,
  company text NOT NULL CHECK (company <> ''),
  owner text NOT NULL,
  PRIMARY KEY (company, api, type, id)
);

CREATE TABLE IF NOT EXISTS share_grants (
  id bigserial PRIMARY KEY,
  company text NOT NULL CHECK (company <> ''),
  type text NOT NULL,
  object_id text NOT NULL,
  grantee text NOT NULL,
  actions text[] NOT NULL,
  expires_at timestamptz NOT NULL,
  reason text NOT NULL,
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz
);

CREATE TABLE IF NOT EXISTS claims (
  id bigserial PRIMARY KEY,
  company text NOT NULL CHECK (company <> ''),
  kind text NOT NULL CHECK (kind IN ('coupon', 'payment')),
  reference text NOT NULL,
  state text NOT NULL CHECK (state IN ('claimed', 'settled', 'released')),
  UNIQUE (company, kind, reference)
);

CREATE TABLE IF NOT EXISTS events (
  id bigserial PRIMARY KEY,
  stream_position text NOT NULL UNIQUE,
  event_id text NOT NULL, -- Event.id; an outcome carries the id of its decision
  kind text NOT NULL CHECK (kind IN ('decision', 'outcome')),
  request_id text NOT NULL,
  ts timestamptz NOT NULL,
  company text CHECK (company <> ''),
  user_id text,
  role text,
  session_ref text,
  operation text,
  decision text NOT NULL,
  reasons text[] NOT NULL DEFAULT '{}',
  status integer,
  score double precision,
  mode text CHECK (mode IN ('alert', 'block')),
  latency_ms double precision,
  snapshot jsonb NOT NULL DEFAULT '{}',
  count integer NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS audit_log (
  id bigserial PRIMARY KEY,
  ts timestamptz NOT NULL DEFAULT now(),
  company text CHECK (company <> ''),
  actor text NOT NULL,
  action text NOT NULL,
  target text NOT NULL,
  detail jsonb NOT NULL DEFAULT '{}',
  prev_hash bytea NOT NULL UNIQUE, -- the chain cannot fork, whatever the caller's isolation level
  hash bytea NOT NULL UNIQUE
);

CREATE TABLE IF NOT EXISTS admin_users (
  id bigserial PRIMARY KEY,
  company text CHECK (company <> ''),
  username text NOT NULL,
  role text NOT NULL CHECK (role IN ('viewer', 'company_admin', 'api_owner')),
  password_hash text NOT NULL,
  mfa_secret_encrypted bytea,
  must_change_password boolean NOT NULL DEFAULT true,
  disabled boolean NOT NULL DEFAULT false,
  setup_code_hash text,
  recovery_code_hashes text[] NOT NULL DEFAULT '{}',
  session_version integer NOT NULL DEFAULT 0,
  CHECK ((role = 'api_owner') = (company IS NULL))
);
-- Unique across companies and ignoring case: otherwise one company could add another's username, or 'Alice'
-- beside 'alice', and block that sign-in. Callers need not normalise case.
CREATE UNIQUE INDEX IF NOT EXISTS admin_users_username_ci ON admin_users (lower(username));

-- Users of the protected application (D9).
CREATE TABLE IF NOT EXISTS app_users (
  company text NOT NULL CHECK (company <> ''),
  user_id text NOT NULL,
  email text, -- unique across companies and ignoring case (index below), for the same reason as admin_users.username
  first_seen timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (company, user_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS app_users_email_ci ON app_users (lower(email));

CREATE TABLE IF NOT EXISTS revocations (
  id bigserial PRIMARY KEY,
  company text NOT NULL CHECK (company <> ''),
  session_ref text NOT NULL,
  user_id text,
  reason text NOT NULL,
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  lifted_at timestamptz
);

CREATE TABLE IF NOT EXISTS locks (
  id bigserial PRIMARY KEY,
  company text NOT NULL CHECK (company <> ''),
  user_id text NOT NULL,
  reason text NOT NULL,
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  lifted_at timestamptz
);

-- Append-only chain. Services reach it only through append_audit, which runs as the table owner
-- and locks the chain head, so there is one chain. Triggers block UPDATE, DELETE and TRUNCATE for every role.
CREATE OR REPLACE FUNCTION audit_log_block_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'audit_log is append-only';
END $$;

DROP TRIGGER IF EXISTS audit_log_no_change ON audit_log;
CREATE TRIGGER audit_log_no_change BEFORE UPDATE OR DELETE ON audit_log
  FOR EACH ROW EXECUTE FUNCTION audit_log_block_change();
DROP TRIGGER IF EXISTS audit_log_no_truncate ON audit_log;
CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log
  FOR EACH STATEMENT EXECUTE FUNCTION audit_log_block_change();

CREATE OR REPLACE FUNCTION append_audit(p_company text, p_actor text, p_action text, p_target text, p_detail jsonb)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp SET lock_timeout = '2s' AS $$
DECLARE
  v_prev bytea;
  v_id bigint;
  v_ts timestamptz := clock_timestamp();
  v_session_company text := NULLIF(horkos_login_company(), '');
BEGIN
  -- The caller is trusted for identity (the database cannot verify it), but an entry must name what it records.
  IF coalesce(p_actor, '') = '' OR coalesce(p_action, '') = '' OR coalesce(p_target, '') = '' THEN
    RAISE EXCEPTION 'audit entries need actor, action and target';
  END IF;
  -- A login bound to one company cannot write an entry for another company.
  IF v_session_company IS NOT NULL AND p_company IS DISTINCT FROM v_session_company THEN
    RAISE EXCEPTION 'audit company must match the session company';
  END IF;
  -- Admin logins name their company, or NULL only as the API owner login.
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
  -- Hashed as a JSON array (no delimiter ambiguity) with epoch time (independent of session time zone).
  INSERT INTO audit_log (id, ts, company, actor, action, target, detail, prev_hash, hash)
  VALUES (v_id, v_ts, p_company, p_actor, p_action, p_target, COALESCE(p_detail, '{}'::jsonb), v_prev,
          sha256(v_prev || convert_to(jsonb_build_array(v_id, extract(epoch FROM v_ts), p_company, p_actor, p_action,
                                                        p_target, COALESCE(p_detail, '{}'::jsonb))::text, 'UTF8')));
  RETURN v_id;
END $$;

-- A revoked share cannot be revived or re-dated. Only a new grant restores access.
CREATE OR REPLACE FUNCTION share_grants_check_revoke() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN
    RAISE EXCEPTION 'a revoked share grant cannot be revived';
  END IF;
  RETURN NEW;
END $$;

DROP TRIGGER IF EXISTS share_grants_revoke_final ON share_grants;
CREATE TRIGGER share_grants_revoke_final BEFORE UPDATE OF revoked_at ON share_grants
  FOR EACH ROW EXECUTE FUNCTION share_grants_check_revoke();

-- 'settled' is final, so a used coupon or payment cannot be reused. 'released' may only go back to 'claimed' (a new attempt).
CREATE OR REPLACE FUNCTION claims_check_state() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.state = 'settled' AND NEW.state <> OLD.state THEN
    RAISE EXCEPTION 'claim state is final once it is settled';
  END IF;
  IF OLD.state = 'released' AND NEW.state = 'settled' THEN
    RAISE EXCEPTION 'a released claim must be claimed again before it is settled';
  END IF;
  RETURN NEW;
END $$;

DROP TRIGGER IF EXISTS claims_state_final ON claims;
CREATE TRIGGER claims_state_final BEFORE UPDATE OF state ON claims
  FOR EACH ROW EXECUTE FUNCTION claims_check_state();

-- Gateway maps a login email to its company before any company is set. Returns one company, nothing else.
-- NULL when no company, or more than one, has the address: an ambiguous login fails closed.
CREATE OR REPLACE FUNCTION company_for_email(p_email text) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT min(company) FROM app_users WHERE lower(email) = lower(p_email) HAVING count(*) = 1
$$;

-- Admin sign-in maps a username to its company before any company is set.
-- NULL for the API owner, for unknown names, and for a name that more than one account has.
CREATE OR REPLACE FUNCTION company_for_username(p_username text) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT min(company) FROM admin_users WHERE lower(username) = lower(p_username) HAVING count(*) = 1
$$;

-- Which company a login belongs to. Written by pg_init.sh and migrate.provision_logins (gateway and admin per company, API owner).
-- The database reads it from session_user, which a client cannot change; a SET of a company setting does nothing.
CREATE TABLE IF NOT EXISTS db_logins (
  login text PRIMARY KEY,
  company text CHECK (company <> ''),
  api_owner boolean NOT NULL DEFAULT false,
  CHECK (NOT (api_owner AND company IS NOT NULL))
);
REVOKE ALL ON db_logins FROM PUBLIC;

-- Company of the connected login. NULL for unscoped and API owner logins (they see no company rows).
CREATE OR REPLACE FUNCTION horkos_login_company() RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT company FROM db_logins WHERE login = session_user
$$;

-- True only for the API owner login. The admin service cannot raise it for itself.
CREATE OR REPLACE FUNCTION horkos_login_api_owner() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT coalesce((SELECT api_owner FROM db_logins WHERE login = session_user), false)
$$;

-- Row-level security: company comes from the connected login (db_logins), never from a session setting.
-- No company login means no rows (fail closed). The table owner bypasses RLS; no service role does.
ALTER TABLE access_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE object_owners ENABLE ROW LEVEL SECURITY;
ALTER TABLE share_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE claims ENABLE ROW LEVEL SECURITY;
ALTER TABLE events ENABLE ROW LEVEL SECURITY;
ALTER TABLE app_users ENABLE ROW LEVEL SECURITY;
ALTER TABLE revocations ENABLE ROW LEVEL SECURITY;
ALTER TABLE locks ENABLE ROW LEVEL SECURITY;
ALTER TABLE admin_users ENABLE ROW LEVEL SECURITY;
-- A company sees only its own accounts. API owner accounts (company IS NULL) need the API owner login;
-- other logins see no rows for them.
DROP POLICY IF EXISTS company_isolation ON admin_users;
CREATE POLICY company_isolation ON admin_users
  USING (company = horkos_login_company()
    OR (company IS NULL AND horkos_login_api_owner()))
  WITH CHECK (company = horkos_login_company()
    OR (company IS NULL AND horkos_login_api_owner()));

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
-- The record writer copies events across companies, so it gets an insert-only policy.
DROP POLICY IF EXISTS writer_insert ON events;
CREATE POLICY writer_insert ON events FOR INSERT TO horkos_record_writer WITH CHECK (true);
-- The writer may raise count on any event (repeated denials); column grants below limit it to that column.
-- Postgres applies SELECT policies to the rows an UPDATE reads, so the writer needs a read policy too (column grants limit it).
DROP POLICY IF EXISTS writer_read ON events;
CREATE POLICY writer_read ON events FOR SELECT TO horkos_record_writer USING (true);
DROP POLICY IF EXISTS writer_update ON events;
CREATE POLICY writer_update ON events FOR UPDATE TO horkos_record_writer USING (true) WITH CHECK (true);

-- Audit: the admin service reads only its company's entries. The record writer copies every entry, so it reads all.
-- Writes go through append_audit (table owner), which bypasses RLS and keeps its own chain lock.
ALTER TABLE audit_log ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS writer_read_all ON audit_log;
CREATE POLICY writer_read_all ON audit_log FOR SELECT TO horkos_record_writer USING (true);
DROP POLICY IF EXISTS company_isolation ON audit_log;
CREATE POLICY company_isolation ON audit_log FOR SELECT TO horkos_admin
  USING (company = horkos_login_company()
    OR (company IS NULL AND horkos_login_api_owner()));
-- Entries with no company are the API owner's, under the same rule.
DROP POLICY IF EXISTS owner_scope ON events;
CREATE POLICY owner_scope ON events FOR SELECT TO horkos_admin
  USING (company = horkos_login_company()
    OR (company IS NULL AND horkos_login_api_owner()));

-- Rights. One statement per grant, so the test can read them. No PUBLIC rights on any table or function.
REVOKE ALL ON audit_log, access_rules, object_owners, share_grants, claims, events, admin_users, api_specs, app_users, revocations, locks FROM PUBLIC;
REVOKE ALL ON FUNCTION append_audit(text, text, text, text, jsonb) FROM PUBLIC;

-- Gateway: reads rules, grants and application users; adds users seen, ownership (never overwritten), claims,
-- revocations and locks; settles claims.
GRANT SELECT ON app_users TO horkos_gateway;
GRANT INSERT (company, user_id) ON app_users TO horkos_gateway;
GRANT INSERT ON revocations TO horkos_gateway;
GRANT SELECT ON revocations TO horkos_gateway;
GRANT USAGE ON SEQUENCE revocations_id_seq TO horkos_gateway;
GRANT INSERT ON locks TO horkos_gateway;
GRANT SELECT ON locks TO horkos_gateway;
GRANT USAGE ON SEQUENCE locks_id_seq TO horkos_gateway;
GRANT SELECT ON access_rules TO horkos_gateway;
GRANT SELECT ON share_grants TO horkos_gateway;
GRANT SELECT ON object_owners TO horkos_gateway;
GRANT INSERT ON object_owners TO horkos_gateway;
GRANT SELECT ON claims TO horkos_gateway;
GRANT INSERT ON claims TO horkos_gateway;
GRANT UPDATE (state) ON claims TO horkos_gateway;
GRANT USAGE ON SEQUENCE claims_id_seq TO horkos_gateway;

-- Record writer: adds events, appends audit through the function, reads audit entries to copy them.
GRANT INSERT ON events TO horkos_record_writer;
GRANT SELECT (stream_position, count) ON events TO horkos_record_writer;
GRANT UPDATE (count) ON events TO horkos_record_writer;
GRANT USAGE ON SEQUENCE events_id_seq TO horkos_record_writer;
GRANT SELECT ON audit_log TO horkos_record_writer;
GRANT EXECUTE ON FUNCTION append_audit(text, text, text, text, jsonb) TO horkos_record_writer;

-- Gateway: email to company lookup only.
REVOKE ALL ON FUNCTION company_for_email(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION company_for_email(text) TO horkos_gateway;

-- Admin service: username to company lookup for sign-in.
REVOKE ALL ON FUNCTION company_for_username(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION company_for_username(text) TO horkos_admin;

-- Admin service: manages specs, rules, grants, owner import, admin accounts and claim release. Reads events and audit.
GRANT SELECT ON api_specs TO horkos_admin;
GRANT INSERT ON api_specs TO horkos_admin;
GRANT USAGE ON SEQUENCE api_specs_id_seq TO horkos_admin;
GRANT SELECT ON access_rules TO horkos_admin;
GRANT INSERT ON access_rules TO horkos_admin;
GRANT UPDATE ON access_rules TO horkos_admin;
GRANT USAGE ON SEQUENCE access_rules_id_seq TO horkos_admin;
GRANT SELECT ON share_grants TO horkos_admin;
GRANT INSERT ON share_grants TO horkos_admin;
GRANT UPDATE (revoked_at) ON share_grants TO horkos_admin;
GRANT USAGE ON SEQUENCE share_grants_id_seq TO horkos_admin;
GRANT SELECT ON object_owners TO horkos_admin;
GRANT INSERT ON object_owners TO horkos_admin;
GRANT SELECT ON claims TO horkos_admin;
GRANT UPDATE (state) ON claims TO horkos_admin;
GRANT SELECT ON events TO horkos_admin;
GRANT SELECT ON app_users TO horkos_admin;
GRANT INSERT ON app_users TO horkos_admin;
GRANT UPDATE (email) ON app_users TO horkos_admin;
GRANT SELECT ON revocations TO horkos_admin;
GRANT INSERT ON revocations TO horkos_admin;
GRANT UPDATE (lifted_at) ON revocations TO horkos_admin;
GRANT USAGE ON SEQUENCE revocations_id_seq TO horkos_admin;
GRANT SELECT ON locks TO horkos_admin;
GRANT INSERT ON locks TO horkos_admin;
GRANT UPDATE (lifted_at) ON locks TO horkos_admin;
GRANT USAGE ON SEQUENCE locks_id_seq TO horkos_admin;
GRANT SELECT ON audit_log TO horkos_admin;
GRANT EXECUTE ON FUNCTION append_audit(text, text, text, text, jsonb) TO horkos_admin;
GRANT SELECT ON admin_users TO horkos_admin;
GRANT INSERT ON admin_users TO horkos_admin;
-- Role and company are set when an account is created, never changed afterwards.
GRANT UPDATE (password_hash, mfa_secret_encrypted, must_change_password, disabled, setup_code_hash,
              recovery_code_hashes, session_version) ON admin_users TO horkos_admin;
GRANT USAGE ON SEQUENCE admin_users_id_seq TO horkos_admin;

-- Admin service tables (admin/). consumer is the event writer's stream position.
CREATE TABLE IF NOT EXISTS consumer (name text PRIMARY KEY, last_id text NOT NULL);
-- Dashboard account state by username. Who exists, with which company and role, comes from the secret file.
CREATE TABLE IF NOT EXISTS accounts (
  username text PRIMARY KEY,
  password_hash text,
  setup_hash text,
  must_change integer NOT NULL DEFAULT 1,
  mfa text,
  version integer NOT NULL DEFAULT 0,
  disabled integer NOT NULL DEFAULT 0,
  role text CHECK (role IN ('admin', 'viewer', 'api_owner')),
  company text CHECK (company <> '')
);
CREATE TABLE IF NOT EXISTS feedback (
  id bigserial PRIMARY KEY,
  company text NOT NULL CHECK (company <> ''),
  event_id text NOT NULL,
  verdict text NOT NULL,
  actor text NOT NULL,
  ts timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS company_mode (
  company text PRIMARY KEY CHECK (company <> ''),
  mode text NOT NULL CHECK (mode IN ('alert', 'block'))
);
CREATE TABLE IF NOT EXISTS rules_state (
  company text PRIMARY KEY CHECK (company <> ''),
  version integer NOT NULL,
  spec text
);
CREATE TABLE IF NOT EXISTS access_rows (
  id bigserial PRIMARY KEY,
  company text NOT NULL CHECK (company <> ''),
  operation text NOT NULL,
  draft text NOT NULL,
  approved text,
  change text NOT NULL,
  UNIQUE (company, operation)
);
-- Shared by every company: the routes the gateway serves.
CREATE TABLE IF NOT EXISTS route_table (
  id integer PRIMARY KEY CHECK (id = 1),
  routes text NOT NULL
);
ALTER TABLE route_table ADD COLUMN IF NOT EXISTS draft_spec text;
ALTER TABLE route_table ADD COLUMN IF NOT EXISTS draft_version integer NOT NULL DEFAULT 0;
CREATE TABLE IF NOT EXISTS id_names (
  company text NOT NULL CHECK (company <> ''),
  name text NOT NULL,
  type text, -- NULL: marked as not owned
  PRIMARY KEY (company, name)
);
ALTER TABLE share_grants ADD COLUMN IF NOT EXISTS grant_id text UNIQUE; -- the public id of a grant
CREATE INDEX IF NOT EXISTS events_company_event ON events (company, event_id);
CREATE INDEX IF NOT EXISTS audit_log_company_target ON audit_log (company, target);
ALTER TABLE feedback ENABLE ROW LEVEL SECURITY;
ALTER TABLE company_mode ENABLE ROW LEVEL SECURITY;
ALTER TABLE rules_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE access_rows ENABLE ROW LEVEL SECURITY;
ALTER TABLE id_names ENABLE ROW LEVEL SECURITY;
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
REVOKE ALL ON consumer, accounts, feedback, company_mode, rules_state, access_rows, route_table, id_names FROM PUBLIC;
GRANT SELECT ON consumer TO horkos_record_writer;
GRANT INSERT ON consumer TO horkos_record_writer;
GRANT UPDATE (last_id) ON consumer TO horkos_record_writer;
GRANT SELECT ON accounts TO horkos_admin;
GRANT INSERT ON accounts TO horkos_admin;
GRANT UPDATE (password_hash, setup_hash, must_change, mfa, version) ON accounts TO horkos_admin;
GRANT UPDATE (company, role, disabled) ON accounts TO horkos_admin;
-- #238: a company login sees and writes only its own accounts; the API owner login sees all of them (D6).
ALTER TABLE accounts ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS company_isolation ON accounts;
CREATE POLICY company_isolation ON accounts
  USING (company = horkos_login_company() OR horkos_login_api_owner())
  WITH CHECK (company = horkos_login_company() OR horkos_login_api_owner());
-- The company of an account before its login is chosen (sign-in). Returns only the company name.
CREATE OR REPLACE FUNCTION account_company(p_username text) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT company FROM accounts WHERE username = p_username
$$;
REVOKE ALL ON FUNCTION account_company(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION account_company(text) TO horkos_admin;
-- True for an API owner account, so a sign-in name can get the API owner login only when it is one (migration 0008).
CREATE OR REPLACE FUNCTION account_is_owner(p_username text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT coalesce((SELECT role = 'api_owner' FROM accounts WHERE username = p_username), false)
$$;
REVOKE ALL ON FUNCTION account_is_owner(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION account_is_owner(text) TO horkos_admin;
GRANT SELECT ON feedback TO horkos_admin;
GRANT INSERT ON feedback TO horkos_admin;
GRANT USAGE ON SEQUENCE feedback_id_seq TO horkos_admin;
GRANT SELECT ON company_mode TO horkos_admin;
GRANT INSERT ON company_mode TO horkos_admin;
GRANT UPDATE (mode) ON company_mode TO horkos_admin;
GRANT SELECT ON rules_state TO horkos_admin;
GRANT INSERT ON rules_state TO horkos_admin;
GRANT UPDATE (version, spec) ON rules_state TO horkos_admin;
GRANT SELECT ON access_rows TO horkos_admin;
GRANT INSERT ON access_rows TO horkos_admin;
GRANT UPDATE (draft, approved, change) ON access_rows TO horkos_admin;
GRANT DELETE ON access_rows TO horkos_admin;
GRANT USAGE ON SEQUENCE access_rows_id_seq TO horkos_admin;
GRANT SELECT ON route_table TO horkos_admin;
GRANT INSERT ON route_table TO horkos_admin;
GRANT UPDATE (routes) ON route_table TO horkos_admin;
GRANT UPDATE (draft_spec, draft_version) ON route_table TO horkos_admin;
GRANT SELECT ON id_names TO horkos_admin;
GRANT INSERT ON id_names TO horkos_admin;
GRANT UPDATE (type) ON id_names TO horkos_admin;

-- Audit chain check for admin/audit.py verify. Returns the ids of entries whose hash does not match their contents,
-- or whose link to the previous entry does not match. A changed row breaks its own hash; a removed row breaks the link
-- of the entry after it. Hash formula must stay the same as append_audit in common/schema.sql.
CREATE OR REPLACE FUNCTION audit_chain_breaks() RETURNS SETOF bigint
LANGUAGE sql STABLE SECURITY INVOKER SET search_path = public, pg_temp AS $$
  SELECT a.id FROM (
    SELECT id, ts, company, actor, action, target, detail, prev_hash, hash,
           coalesce(lag(hash) OVER (ORDER BY id), '\x'::bytea) AS expected_prev
    FROM audit_log
  ) a
  WHERE a.prev_hash IS DISTINCT FROM a.expected_prev
     OR a.hash IS DISTINCT FROM sha256(a.prev_hash || convert_to(jsonb_build_array(a.id, extract(epoch FROM a.ts),
          a.company, a.actor, a.action, a.target, a.detail)::text, 'UTF8'))
  ORDER BY a.id
$$;
REVOKE ALL ON FUNCTION audit_chain_breaks() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION audit_chain_breaks() TO horkos_record_writer;

COMMIT;
