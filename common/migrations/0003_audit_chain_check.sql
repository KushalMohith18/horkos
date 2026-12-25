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
