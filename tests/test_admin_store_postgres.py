"""Admin store on PostgreSQL (#38), against the real schema and roles on a throwaway server.

Row-level security and append-only audit are checked with the admin role. The 503 test builds the app on a
store whose PostgreSQL is not listening. No mocks, no skips: a missing PostgreSQL binary fails the run.
ASSUMPTION: Store(dsn) takes a PostgreSQL DSN as its only argument. If the port uses another signature,
change only the arguments in down_app; the 503 expectation stays.
"""
import socket

import httpx
import pytest

from admin.app import create_app
from admin.auth import User, require_admin, require_step_up
from common import keys
from tests.test_db_live import ADMIN, denied, ok, server  # noqa: F401  (server is the module fixture)

PREFIX = "/admin/v1"
AUDIT_ACME = "SELECT append_audit('acme', 'a|b', 'c', 't', '{}');"


def closed_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]  # nothing listens on it once the socket is closed


def test_admin_without_company_context_reads_no_company_rows(server):
    ok(server("INSERT INTO admin_users (company, username, role, password_hash) VALUES "
              "('acme', 'store-a1', 'company_admin', 'x'), ('globex', 'store-g1', 'company_admin', 'x');"))
    assert ok(server("SELECT count(*) FROM admin_users;", ADMIN)) == ["0"]
    assert ok(server("SELECT count(*) FROM admin_users;", ADMIN, "acme")) == ["1"]
    assert ok(server("SELECT count(*) FROM admin_users;", ADMIN, "globex")) == ["1"]


def test_admin_cannot_write_another_companys_row(server):
    denied(server("INSERT INTO admin_users (company, username, role, password_hash) "
                  "VALUES ('globex', 'store-g2', 'viewer', 'x');", ADMIN, "acme"), "row-level security")


def test_audit_append_needs_the_session_company(server):
    denied(server("SELECT append_audit(NULL, 'a|b', 'c', 't', '{}');", ADMIN), "session company")


def test_admin_audit_is_appended_and_never_edited(server):
    ok(server(AUDIT_ACME, ADMIN, "acme"))
    # Refused either by missing privilege or by the append-only trigger; both leave the row unchanged.
    for sql in ("UPDATE audit_log SET actor = 'x';", "DELETE FROM audit_log;"):
        result = server(sql, ADMIN, "acme")
        assert result.returncode != 0 and ("permission denied" in result.stderr or "append-only" in result.stderr), \
            result.stderr
    assert ok(server("SELECT count(*) FROM audit_log WHERE actor = 'x';", ADMIN, "acme")) == ["0"]


@pytest.fixture
def down_app(redis):
    """Admin app whose store points at a PostgreSQL that is not running."""
    dsn = f"postgresql://{ADMIN}@127.0.0.1:{closed_port()}/horkos?connect_timeout=2"
    app = create_app(redis=redis, users=[], dsn=dsn, writer_dsn=dsn)
    app.dependency_overrides[require_admin] = lambda: User("a1", "acme", "admin")
    app.dependency_overrides[require_step_up] = lambda: User("a1", "acme", "admin")
    return app


async def test_admin_change_is_refused_with_503_when_postgresql_is_down(down_app, redis):
    await redis.set(keys.rules("acme"), '[{"approved": true}]')  # so the block-mode gate has to ask the database
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=down_app), base_url="https://admin") as c:
        r = await c.put(PREFIX + "/settings/mode", json={"mode": "block"}, headers={"X-CSRF-Token": "test"})
    assert r.status_code == 503, r.text
    assert await redis.hget(keys.settings("acme"), "mode") is None  # nothing changed
    assert set(r.json()) == {"error"}
    assert "Traceback" not in r.text and "password" not in r.text.lower()
