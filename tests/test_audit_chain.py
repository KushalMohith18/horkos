"""Tamper-evident append-only audit log (#44): role rights, chain verification, refused admin actions.

Real schema and roles on the throwaway PostgreSQL (tests/pg.py), and the admin app in process with fakeredis.
The verify command is run through admin.audit.main, the same entry point as `python -m admin.audit verify`.
"""
import asyncio
import contextlib

import psycopg
import pytest

from admin import audit
from admin.store import Store
from common import db
from tests.pg import _dsn
from writer import audit_copy
from tests.test_admin_review import (  # noqa: F401  (fixtures and helpers of the admin app tests)
    API, REF, USERS, actions, app, browser, make_app, sign_in)

AUDIT_ROW = "SELECT append_audit('{company}', 'chain-admin', 'chain.test', 'target-{i}', '{{}}'::jsonb);"


def append(pg, n: int, company: str = "acme") -> None:
    with psycopg.connect(_dsn(db.ADMIN_ROLE), autocommit=True) as conn:
        conn.execute("SELECT set_config('horkos.company', %s, false)", (company,))
        for i in range(n):
            conn.execute(AUDIT_ROW.format(company=company, i=i))


def ids(pg) -> list[int]:
    return [r[0] for r in pg.query("SELECT id FROM audit_log ORDER BY id")]


def remove(*row_ids: int) -> None:
    with psycopg.connect(_dsn("postgres"), autocommit=True) as conn:
        conn.execute("SET session_replication_role = replica")  # bypasses the append-only trigger, as an attacker with DB rights would
        for row_id in row_ids:
            conn.execute("DELETE FROM audit_log WHERE id = %s", (row_id,))


async def copy_to_position(store: Store, last_id: int) -> None:
    """Runs the copy writer until the copy position reaches last_id, then stops it as a killed service would."""
    task = asyncio.create_task(audit_copy.run(store))
    try:
        for _ in range(200):
            if store.audit_copy_position() >= last_id:
                break
            await asyncio.sleep(0.05)
    finally:
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task
    assert store.audit_copy_position() >= last_id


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


# Criterion 2: the verify command detects a changed row and a removed row, including the newest.
def test_intact_chain_verifies(pg, capsys, monkeypatch, tmp_path):
    monkeypatch.setenv("HORKOS_AUDIT_COPY", str(tmp_path / "copy.jsonl"))
    append(pg, 4)
    store = Store(**pg.dsns())
    asyncio.run(copy_to_position(store, ids(pg)[-1]))
    assert audit.main(["verify"], store) == 0
    assert capsys.readouterr().out == "ok\n"
    store.close()


def test_a_changed_row_is_detected(pg, capsys):
    append(pg, 4)
    target = ids(pg)[1]
    with psycopg.connect(_dsn("postgres"), autocommit=True) as conn:
        conn.execute("SET session_replication_role = replica")  # bypasses the append-only trigger, as an attacker with DB rights would
        conn.execute("UPDATE audit_log SET actor = 'forged' WHERE id = %s", (target,))
    store = Store(**pg.dsns())
    assert audit.broken_ids(store) == [target]
    assert audit.main(["verify"], store) == 1
    assert f"broken audit entries: {target}" in capsys.readouterr().out
    store.close()


def test_a_removed_row_is_detected(pg, capsys):
    append(pg, 4)
    all_ids = ids(pg)
    remove(all_ids[1])
    store = Store(**pg.dsns())
    assert audit.broken_ids(store) == [all_ids[2]]  # the entry after the gap no longer links
    assert audit.main(["verify"], store) == 1
    store.close()


def test_a_removed_newest_row_is_detected_by_the_copy(pg, capsys, monkeypatch, tmp_path):
    monkeypatch.setenv("HORKOS_AUDIT_COPY", str(tmp_path / "copy.jsonl"))
    append(pg, 3)
    all_ids = ids(pg)
    store = Store(**pg.dsns())
    asyncio.run(copy_to_position(store, all_ids[-1]))
    remove(all_ids[-1])
    assert audit.broken_ids(store) == []  # the chain alone cannot see a removed last row
    assert audit.main(["verify"], store) == 1
    assert f"broken audit entries: {all_ids[-1]}" in capsys.readouterr().out
    store.close()


def test_a_removed_row_is_detected_when_the_next_row_belongs_to_another_company(pg, capsys):
    append(pg, 2, company="acme")
    append(pg, 1, company="globex")
    all_ids = ids(pg)
    remove(all_ids[1])
    store = Store(**pg.dsns())
    broken = audit.broken_ids(store)
    assert broken == [all_ids[2]]  # the globex entry after the gap is reported for every company
    assert audit.main(["verify"], store) == 1
    store.close()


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
