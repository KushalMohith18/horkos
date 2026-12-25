"""Tamper-evident append-only audit log (#44): role rights, chain verification, refused admin actions.

Real schema and roles on the throwaway PostgreSQL (tests/pg.py), and the admin app in process with fakeredis.
ASSUMPTION: admin.audit.verify_chain(store, company) returns the ids of entries whose chain does not check out
(empty list when the chain is intact). If the port names it differently, change only the import and the call.
"""
import psycopg
import pytest

from admin.audit import verify_chain
from admin.store import Store
from common import db
from tests.pg import _dsn
from tests.test_admin_review import (  # noqa: F401  (fixtures and helpers of the admin app tests)
    API, REF, USERS, actions, app, browser, make_app, sign_in)

AUDIT_ROW = "SELECT append_audit('acme', 'chain-admin', 'chain.test', 'target-{i}', '{{}}'::jsonb);"


def append(pg, n: int) -> None:
    with psycopg.connect(_dsn(db.ADMIN_ROLE), autocommit=True) as conn:
        conn.execute("SELECT set_config('horkos.company', 'acme', false)")
        for i in range(n):
            conn.execute(AUDIT_ROW.format(i=i))


def ids(pg) -> list[int]:
    return [r[0] for r in pg.query("SELECT id FROM audit_log ORDER BY id")]


# Criterion 1: application roles cannot update or delete audit rows.
@pytest.mark.parametrize("role", [db.ADMIN_ROLE, db.WRITER_ROLE, db.GATEWAY_ROLE])
@pytest.mark.parametrize("sql", ["UPDATE audit_log SET actor = 'x';", "DELETE FROM audit_log;"])
def test_application_roles_cannot_change_or_delete_audit_rows(pg, role, sql):
    append(pg, 1)
    before = pg.query("SELECT id, actor, hash FROM audit_log ORDER BY id")
    with pytest.raises(psycopg.Error):
        with psycopg.connect(_dsn(role), autocommit=True) as conn:
            conn.execute("SELECT set_config('horkos.company', 'acme', false)")
            conn.execute(sql)
    assert pg.query("SELECT id, actor, hash FROM audit_log ORDER BY id") == before


# Criterion 2: the verify command detects a changed row and a removed row.
def test_intact_chain_verifies(pg):
    append(pg, 4)
    assert verify_chain(Store(**pg.dsns()), "acme") == []


def test_a_changed_row_is_detected(pg):
    append(pg, 4)
    target = ids(pg)[1]
    with psycopg.connect(_dsn("postgres"), autocommit=True) as conn:
        conn.execute("SET session_replication_role = replica")  # bypasses the append-only trigger, as an attacker with DB rights would
        conn.execute("UPDATE audit_log SET actor = 'forged' WHERE id = %s", (target,))
    assert verify_chain(Store(**pg.dsns()), "acme") == [target]


def test_a_removed_row_is_detected(pg):
    append(pg, 4)
    all_ids = ids(pg)
    with psycopg.connect(_dsn("postgres"), autocommit=True) as conn:
        conn.execute("SET session_replication_role = replica")
        conn.execute("DELETE FROM audit_log WHERE id = %s", (all_ids[1],))
    assert verify_chain(Store(**pg.dsns()), "acme") != []  # the entry after the gap no longer links


# Criterion 3: a refused admin action (403) appears with actor and time, and no secrets.
async def test_refused_admin_action_is_audited_with_actor_and_time_and_no_secrets(app):
    async with browser(app) as c:
        viewer = USERS[1]  # acme viewer
        r = await sign_in(c, viewer["username"])
        assert r.status_code == 200, r.text
        refused = await c.post(f"{API}/sessions/{REF}/revoke", json={"reason": "r"})
        assert refused.status_code == 403

    entries = [r for r in app.state.store.audit_list("acme", None, 50) if r["actor"] == viewer["username"]]
    assert entries, "the 403 must be audited"
    refusal = entries[0]
    assert refusal["ts"] and refusal["action"]
    text = repr(refusal).lower()
    for secret in (viewer["password"].lower(), "csrf", "__host-horkos_session", "set-cookie"):
        assert secret not in text
