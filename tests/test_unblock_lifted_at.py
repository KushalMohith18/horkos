"""Ticket 141: an admin unblock sets lifted_at in PostgreSQL in the same request as the Redis delete.

In process with fakeredis and SQLite. The PostgreSQL connection is a recording fake, so the statements are checked
without a database. The live-database part is in test_unblock_lifted_at_live.py.
"""
import asyncio
import time

import httpx
import pytest
from fastapi import FastAPI

from admin import routes_timeline
from admin.auth import User, require_step_up, require_user
from admin.store import Store
from common import db, keys
from common.events import Event, session_ref

PREFIX = "/admin/v1"
REF = session_ref("sid-1")


_REAL_LIFT = routes_timeline._lift


@pytest.fixture(autouse=True)
def real_lift(monkeypatch):
    monkeypatch.setattr(routes_timeline, "_lift", _REAL_LIFT)  # the in-memory fake replaces it for every test


class _Cursor:
    def __init__(self, conn):
        self.conn = conn
        self.rowcount = 1

    def execute(self, sql, params=None):
        if self.conn.fail:
            raise RuntimeError("postgres unavailable")
        self.conn.statements.append((" ".join(sql.split()), params))

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _Conn:
    def __init__(self, fail=False):
        self.fail = fail
        self.statements = []
        self.committed = False

    def cursor(self):
        return _Cursor(self)

    def commit(self):
        self.committed = True

    def rollback(self):
        pass

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


@pytest.fixture
def recording_pg(monkeypatch):
    conn = _Conn()
    monkeypatch.setattr(db, "connect", lambda role, company=None: setattr(conn, "login", db.login_name(role, company)) or conn)
    return conn


@pytest.fixture
def store(pg):
    return Store(**pg.dsns())


@pytest.fixture
def app(redis, store):
    app = FastAPI()
    app.include_router(routes_timeline.router, prefix=PREFIX)
    app.state.redis = redis
    app.state.store = store
    app.state.rules_lock = asyncio.Lock()
    return app


@pytest.fixture
async def client(app):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://admin") as c:
        yield c


def as_admin(app, company="acme"):
    for dependency in (require_user, require_step_up):
        app.dependency_overrides[dependency] = lambda: User("a1", company, "admin")


def ev(id="e1", user="u-acme-c1") -> str:
    return Event(kind="decision", id=id, ts=time.time(), request_id="r1", company="acme", user_id=user,
                 role="customer", session_ref=REF, operation="GET /orders/{order_id}", decision="block",
                 reasons=["ROLE_DENIED"]).model_dump_json()


def lifted_statements(conn):
    return [(sql, params) for sql, params in conn.statements if "lifted_at" in sql and "UPDATE" in sql.upper()]


async def test_session_unblock_sets_lifted_at_and_clears_redis(app, client, store, redis, recording_pg):
    store.ingest([ev()], "1-0")
    await redis.set(keys.revoked("acme", REF), "1")
    as_admin(app)

    r = await client.post(f"{PREFIX}/sessions/{REF}/unblock", json={"reason": "reviewed"})

    assert r.status_code == 204
    assert not await redis.exists(keys.revoked("acme", REF))
    updates = lifted_statements(recording_pg)
    assert any("revocations" in sql and "session_ref" in sql for sql, _ in updates), recording_pg.statements
    assert any("acme" in (params or ()) and REF in (params or ()) for _, params in updates), updates
    assert recording_pg.committed
    assert recording_pg.login == "horkos_admin_acme"  # the lift runs on the company's own login


async def test_user_unblock_sets_lifted_at_on_locks_and_revocations(app, client, store, redis, recording_pg):
    store.ingest([ev()], "1-0")
    await redis.set(keys.lock("acme", "u-acme-c1"), "1")
    as_admin(app)

    r = await client.post(f"{PREFIX}/users/u-acme-c1/unblock", json={"reason": "reviewed"})

    assert r.status_code == 204
    assert not await redis.exists(keys.lock("acme", "u-acme-c1"))
    tables = " ".join(sql for sql, _ in lifted_statements(recording_pg))
    assert "revocations" in tables and "locks" in tables, recording_pg.statements
    assert any("u-acme-c1" in (params or ()) for _, params in lifted_statements(recording_pg)), recording_pg.statements
    assert recording_pg.committed


async def test_unblock_writes_one_audit_entry_with_reason(app, client, store, redis, recording_pg):
    store.ingest([ev()], "1-0")
    as_admin(app)

    assert (await client.post(f"{PREFIX}/users/u-acme-c1/unblock", json={"reason": "reviewed"})).status_code == 204
    row = store.audit_list("acme", None, 1)[0]
    assert (row["action"], row["target"], row["detail"]) == ("user.unblock", "user:u-acme-c1", "reviewed")


async def test_postgres_failure_keeps_the_block_in_redis(app, client, store, redis, monkeypatch):
    store.ingest([ev()], "1-0")
    await redis.set(keys.lock("acme", "u-acme-c1"), "1")
    failing = _Conn(fail=True)
    monkeypatch.setattr(db, "connect", lambda role: failing)
    as_admin(app)

    r = await client.post(f"{PREFIX}/users/u-acme-c1/unblock", json={"reason": "reviewed"})

    # fail closed: no lock is lifted in Redis when the durable record cannot be updated
    assert r.status_code == 503
    assert await redis.exists(keys.lock("acme", "u-acme-c1"))
