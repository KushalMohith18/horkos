-- The specification draft is global: one draft for every company, uploaded by the API owner and published by it.
-- Re-runnable. Upload writes only these two columns; publish clears draft_spec.
ALTER TABLE route_table ADD COLUMN IF NOT EXISTS draft_spec text;
ALTER TABLE route_table ADD COLUMN IF NOT EXISTS draft_version integer NOT NULL DEFAULT 0;
GRANT UPDATE (draft_spec, draft_version) ON route_table TO horkos_admin;
