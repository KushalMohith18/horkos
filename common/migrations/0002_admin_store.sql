-- Tables, rights and row-level security for the admin store on PostgreSQL, for databases created before it.
-- Re-runnable; the same definitions are in schema.sql.
-- Admin service tables (admin/). consumer is the event writer's stream position.
CREATE TABLE IF NOT EXISTS consumer (name text PRIMARY KEY, last_id text NOT NULL);
-- Dashboard account state by username. Who exists, with which company and role, comes from the secret file.
CREATE TABLE IF NOT EXISTS accounts (
  username text PRIMARY KEY,
  password_hash text,
  setup_hash text,
  must_change integer NOT NULL DEFAULT 1,
  mfa text,
  version integer NOT NULL DEFAULT 0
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
  USING (company = current_setting('horkos.company', true)) WITH CHECK (company = current_setting('horkos.company', true));
DROP POLICY IF EXISTS company_isolation ON company_mode;
CREATE POLICY company_isolation ON company_mode
  USING (company = current_setting('horkos.company', true)) WITH CHECK (company = current_setting('horkos.company', true));
DROP POLICY IF EXISTS company_isolation ON rules_state;
CREATE POLICY company_isolation ON rules_state
  USING (company = current_setting('horkos.company', true)) WITH CHECK (company = current_setting('horkos.company', true));
DROP POLICY IF EXISTS company_isolation ON access_rows;
CREATE POLICY company_isolation ON access_rows
  USING (company = current_setting('horkos.company', true)) WITH CHECK (company = current_setting('horkos.company', true));
DROP POLICY IF EXISTS company_isolation ON id_names;
CREATE POLICY company_isolation ON id_names
  USING (company = current_setting('horkos.company', true)) WITH CHECK (company = current_setting('horkos.company', true));
REVOKE ALL ON consumer, accounts, feedback, company_mode, rules_state, access_rows, route_table, id_names FROM PUBLIC;
GRANT SELECT ON consumer TO horkos_record_writer;
GRANT INSERT ON consumer TO horkos_record_writer;
GRANT UPDATE (last_id) ON consumer TO horkos_record_writer;
GRANT SELECT ON accounts TO horkos_admin;
GRANT INSERT ON accounts TO horkos_admin;
GRANT UPDATE (password_hash, setup_hash, must_change, mfa, version) ON accounts TO horkos_admin;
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
GRANT SELECT ON id_names TO horkos_admin;
GRANT INSERT ON id_names TO horkos_admin;
GRANT UPDATE (type) ON id_names TO horkos_admin;
