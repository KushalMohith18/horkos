-- Accounts created or changed in the dashboard keep their company, role and disabled flag in the database.
-- Re-runnable. Secret-file accounts get a row with these set on their first change (admin/accounts.py materialize).
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS company text CHECK (company <> '');
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS role text CHECK (role IN ('admin', 'viewer', 'api_owner'));
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS disabled integer NOT NULL DEFAULT 0;
GRANT UPDATE (company, role, disabled) ON accounts TO horkos_admin;
