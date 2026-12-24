"""Ticket 141 on a throwaway PostgreSQL server: an unblock sets lifted_at, and the rebuild query skips lifted rows.

Reuses the server fixture and helpers of test_db_live. Skipped when the PostgreSQL binaries are not on PATH.
"""
import pytest

from tests.test_db_live import ADMIN, GATEWAY, MISSING, denied, ok, server  # noqa: F401  (server is a fixture)

pytestmark = pytest.mark.skipif(bool(MISSING), reason="needs initdb, pg_ctl, psql and sh on PATH")

# The rebuild reads only rows that are still in force (gateway/rebuild.py: lifted_at IS NULL).
ACTIVE = "SELECT count(*) FROM {table} WHERE company = 'acme' AND user_id = 'u1' AND lifted_at IS NULL;"
# psql runs quiet and tuples-only, so a count is printed as the row itself.
LIFT = ("WITH lifted AS (UPDATE {table} SET lifted_at = now() WHERE company = 'acme' AND user_id = 'u1' "
        "AND lifted_at IS NULL RETURNING id) SELECT count(*) FROM lifted;")


def test_gateway_cannot_lift_a_lock_or_revocation(server):
    denied(server("UPDATE locks SET lifted_at = now();", GATEWAY, "acme"), "permission denied")
    denied(server("UPDATE revocations SET lifted_at = now();", GATEWAY, "acme"), "permission denied")


def test_admin_unblock_lifts_only_its_company_and_rebuild_skips_it(server):
    ok(server("INSERT INTO app_users (company, user_id) VALUES ('acme', 'u1');"
              "INSERT INTO locks (company, user_id, reason, created_by, expires_at) "
              "VALUES ('acme', 'u1', 'r', 'gateway', now() + interval '1 hour');"
              "INSERT INTO revocations (company, session_ref, user_id, reason, created_by, expires_at) "
              "VALUES ('acme', 's', 'u1', 'r', 'gateway', now() + interval '1 hour');", GATEWAY, "acme"))
    assert ok(server(ACTIVE.format(table="locks"), ADMIN, "acme")) == ["1"]

    # another company's admin cannot lift acme's rows (row-level security)
    assert ok(server(LIFT.format(table="locks"), ADMIN, "globex")) == ["0"]
    assert ok(server(ACTIVE.format(table="locks"), ADMIN, "acme")) == ["1"]

    assert ok(server(LIFT.format(table="locks"), ADMIN, "acme")) == ["1"]
    assert ok(server(LIFT.format(table="revocations"), ADMIN, "acme")) == ["1"]
    assert ok(server(ACTIVE.format(table="locks"), ADMIN, "acme")) == ["0"]
    assert ok(server(ACTIVE.format(table="revocations"), ADMIN, "acme")) == ["0"]
