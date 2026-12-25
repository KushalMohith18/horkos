"""Admin store on PostgreSQL (#38): reads and writes are company-scoped; an unset company reads nothing.

Runs against the real schema and roles on the throwaway server from tests/test_db_live.py. No mocks, no skips.
ASSUMPTION: Store(dsn) takes a PostgreSQL DSN and the same method names as the SQLite store, so a company
argument of "" means no company context.
"""
import pytest

from admin.store import Store
from common import db
from tests.test_db_live import ADMIN, WRITER, denied, ok, server  # noqa: F401  (server is the module fixture)

SEED = ("INSERT INTO events (stream_position, event_id, kind, request_id, ts, company, user_id, role, session_ref, "
        "operation, decision, reasons) VALUES ('{pos}', '{eid}', 'decision', 'r1', now(), '{co}', 'u1', 'customer', "
        "'s1', 'GET /orders', 'block', '{{ROLE_DENIED}}');")


@pytest.fixture
def pg_store(server, monkeypatch):
    # The password goes through PGPASSWORD, not the DSN, so it never shows up in a traceback.
    monkeypatch.setenv("PGPASSWORD", (server.secrets_dir / db.PASSWORD_FILES[ADMIN]).read_text().strip())
    return Store(f"postgresql://{ADMIN}@127.0.0.1:{server.port}/horkos?connect_timeout=5")


def test_unset_company_reads_no_events(server, pg_store):
    ok(server(SEED.format(pos="p-unset", eid="e-unset", co="acme"), WRITER, "acme"))
    assert pg_store.session_events("") == []
    assert pg_store.user_known("", "u1") is False
    assert pg_store.get_event("", "e-unset") is None


def test_each_company_reads_only_its_own_events(server, pg_store):
    ok(server(SEED.format(pos="p-acme", eid="e-acme", co="acme"), WRITER, "acme"))
    ok(server(SEED.format(pos="p-globex", eid="e-globex", co="globex"), WRITER, "globex"))
    assert pg_store.get_event("acme", "e-acme") is not None
    assert pg_store.get_event("acme", "e-globex") is None
    assert pg_store.get_event("globex", "e-acme") is None
    assert pg_store.get_event("globex", "e-globex") is not None


def test_store_audit_is_written_under_its_company(server, pg_store):
    pg_store.audit("acme", "store-actor", "store.test", "target:x", "")
    count = "SELECT count(*) FROM audit_log WHERE actor = 'store-actor';"
    assert ok(server(count, ADMIN, "acme")) == ["1"]
    assert ok(server(count, ADMIN, "globex")) == ["0"]


def test_audit_without_company_is_refused(pg_store):
    with pytest.raises(Exception):
        pg_store.audit("", "store-actor", "store.test", "target:y", "")


def test_service_logins_cannot_bypass_row_level_security(server):
    bypass = ("SELECT count(*) FROM pg_roles r WHERE r.rolname LIKE 'horkos\\_%' AND (r.rolsuper OR r.rolbypassrls "
              "OR EXISTS (SELECT 1 FROM pg_class c WHERE c.relowner = r.oid));")
    assert ok(server(bypass)) == ["0"]


@pytest.mark.parametrize("table,columns,values", [
    ("feedback", "company, event_id, verdict, actor", "'acme', 'e', 'v', 'a'"),
    ("company_mode", "company, mode", "'acme', 'block'"),
    ("rules_state", "company, version", "'acme', 1"),
    ("access_rows", "company, operation, draft, change", "'acme', 'GET /x', '{}', 'new'"),
    ("id_names", "company, name", "'acme', 'x_id'"),
])
def test_admin_store_tables_are_company_isolated(server, table, columns, values):
    insert = f"INSERT INTO {table} ({columns}) VALUES ({values});"
    denied(server(insert, ADMIN, "globex"), "row-level security")
    ok(server(insert, ADMIN, "acme"))
    count = f"SELECT count(*) FROM {table};"
    assert ok(server(count, ADMIN, "acme")) == ["1"]
    assert ok(server(count, ADMIN, "globex")) == ["0"]
    assert ok(server(count, ADMIN)) == ["0"]
