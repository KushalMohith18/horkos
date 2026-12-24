"""Admin store, event writer and timeline routes.

Store tests run against PostgreSQL (schema.sql, row-level security). They need two DSNs and are skipped otherwise:
  HORKOS_TEST_PG_DSN        the horkos_admin role (what the store connects as)
  HORKOS_TEST_PG_OWNER_DSN  the table owner (postgres): clears tables between tests and checks rows past RLS
The route tests that need no database run everywhere; the session identity is overridden.
"""
import asyncio
import os
import time

import httpx
import pytest
from fastapi import FastAPI

from admin import event_writer, routes_timeline
from admin.auth import User, require_step_up, require_user
from admin.store import Store
from common import keys
from common.events import session_ref

PREFIX = "/admin/v1"
PG_DSN = os.environ.get("HORKOS_TEST_PG_DSN")
OWNER_DSN = os.environ.get("HORKOS_TEST_PG_OWNER_DSN")
needs_pg = pytest.mark.skipif(not (PG_DSN and OWNER_DSN),
                              reason="set HORKOS_TEST_PG_DSN and HORKOS_TEST_PG_OWNER_DSN to run store tests")


def ev(id="e1", company="acme", user="u-acme-c1", decision="block", reasons=("ROLE_DENIED",), kind="decision",
       ts=None, **kw) -> str:
    from common.events import Event
    return Event(kind=kind, id=id, ts=ts or time.time(), request_id="r1", company=company, user_id=user,
                 role="customer", session_ref=kw.pop("session_ref", session_ref("sid-1")),
                 operation="GET /orders/{order_id}", decision=decision, reasons=list(reasons), **kw).model_dump_json()


def owner_scalar(sql: str, *args):
    """Raw read as the table owner (bypasses RLS). Only for checking what the store wrote."""
    psycopg = pytest.importorskip("psycopg")
    with psycopg.connect(OWNER_DSN, autocommit=True) as conn:
        return conn.execute(sql, args).fetchone()[0]


@pytest.fixture
def store():
    if not (PG_DSN and OWNER_DSN):
        pytest.skip("set HORKOS_TEST_PG_DSN and HORKOS_TEST_PG_OWNER_DSN to run store tests")
    psycopg = pytest.importorskip("psycopg")
    with psycopg.connect(OWNER_DSN, autocommit=True) as conn:
        conn.execute("TRUNCATE events, audit_log, revocations, locks RESTART IDENTITY")
    return Store(PG_DSN)


@pytest.fixture
def app(redis, store):
    app = FastAPI()
    app.include_router(routes_timeline.router, prefix=PREFIX)
    app.state.redis = redis
    app.state.store = store
    return app


@pytest.fixture
async def client(app):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://admin") as c:
        yield c


def as_user(app, company="acme", role="admin", username="a1"):
    for dependency in (require_user, require_step_up):  # step-up itself is tested in test_admin_auth.py
        app.dependency_overrides[dependency] = lambda: User(username, company, role)


class DownStore:
    """Stands in for a store whose PostgreSQL server cannot be reached: every call fails."""

    def __getattr__(self, name):
        try:
            import psycopg
            error = psycopg.OperationalError
        except ImportError:  # the route treats any storage error the same way
            error = RuntimeError

        def down(*args, **kwargs):
            raise error("server closed the connection unexpectedly")
        return down


async def test_postgres_down_refuses_admin_changes_with_503(redis):
    ref = session_ref("sid-1")
    app = FastAPI()
    app.include_router(routes_timeline.router, prefix=PREFIX)
    app.state.redis = redis
    app.state.store = DownStore()
    as_user(app, role="admin")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://admin") as client:
        assert (await client.post(f"{PREFIX}/sessions/{ref}/revoke", json={"reason": "x"})).status_code == 503
        assert (await client.post(f"{PREFIX}/events/e1/feedback", json={"verdict": "confirmed"})).status_code == 503
        assert (await client.post(f"{PREFIX}/users/u-acme-c1/unblock", json={"reason": "x"})).status_code == 503
    assert not await redis.exists(keys.revoked("acme", ref))
    assert not await redis.exists(keys.lock("acme", "u-acme-c1"))


@needs_pg
async def test_decision_is_stored_once_and_outcome_updates_the_same_id(redis, store):
    ids = [await redis.xadd(keys.EVENTS, {"e": ev(id="x", decision="flag")}),
           await redis.xadd(keys.EVENTS, {"e": "{not json"}),
           await redis.xadd(keys.EVENTS, {"e": ev(id="x", kind="outcome", decision="allow", status=200)})]
    last = ids[-1]
    task = asyncio.create_task(event_writer.run(redis, store))
    for _ in range(100):
        if store.position() == last:
            break
        await asyncio.sleep(0.05)
    task.cancel()
    row = store.get_event("acme", "x")
    assert row["kind"] == "outcome" and row["decision"] == "allow" and row["status"] == 200
    assert owner_scalar("SELECT COUNT(*) FROM events WHERE event_id = 'x'") == 1
    assert store.position() == last
    # survives restart: a new store on the same database sees the same rows and the same position
    restarted = Store(PG_DSN)
    assert restarted.get_event("acme", "x")["status"] == 200
    assert restarted.position() == last


@needs_pg
async def test_company_none_and_foreign_ids_are_invisible(store, app, client):
    store.ingest([ev(id="e1", company="acme"), ev(id="e2", company=None)], "9-0")
    as_user(app, company="globex", role="viewer")
    assert (await client.get(f"{PREFIX}/events/e1")).status_code == 404
    assert (await client.get(f"{PREFIX}/events/e2")).status_code == 404


@needs_pg
async def test_query_without_company_context_returns_no_company_rows(store):
    store.ingest([ev(id="e1", company="acme"), ev(id="e2", company="globex")], "9-0")
    psycopg = pytest.importorskip("psycopg")
    with psycopg.connect(PG_DSN) as conn:
        assert conn.execute("SELECT rolsuper FROM pg_roles WHERE rolname = current_user").fetchone()[0] is False
        # no horkos.company set: row-level security must hide every company row
        assert conn.execute("SELECT COUNT(*) FROM events WHERE company IS NOT NULL").fetchone()[0] == 0
    with psycopg.connect(PG_DSN) as conn:
        conn.execute("SELECT set_config('horkos.company', 'globex', true)")
        ids = [r[0] for r in conn.execute("SELECT event_id FROM events").fetchall()]
    assert ids == ["e2"]  # globex sees only its own event


@needs_pg
async def test_denials_of_one_kind_by_one_user_are_grouped(store, app, client):
    now = time.time() // 60 * 60 - 1          # last second of a clock minute
    store.ingest([ev(id="a", ts=now), ev(id="b", ts=now - 10), ev(id="c", ts=now - 20),
                  ev(id="d", user="u-acme-c2", ts=now - 5), ev(id="e", ts=now - 300)], "9-0")
    as_user(app, role="viewer")
    items = (await client.get(f"{PREFIX}/events")).json()["items"]
    grouped = [i for i in items if i["user_id"] == "u-acme-c1"]
    assert [i["count"] for i in grouped] == [3, 1]          # the event 300 s back is outside the window
    assert any(i["user_id"] == "u-acme-c2" and i["count"] == 1 for i in items)


@needs_pg
async def test_revoke_sets_key_audits_and_hides_foreign_sessions(store, app, client, redis):
    ref = session_ref("sid-1")
    store.ingest([ev(id="e1", company="acme")], "9-0")
    as_user(app, company="acme", role="admin")
    assert (await client.post(f"{PREFIX}/sessions/{ref}/revoke", json={"reason": "stolen"})).status_code == 204
    assert 0 < await redis.ttl(keys.revoked("acme", ref)) <= 86400
    assert store.audit_list("acme", None, 10)[0]["action"] == "session.revoke"
    as_user(app, company="globex", role="admin")
    assert (await client.post(f"{PREFIX}/sessions/{ref}/revoke", json={"reason": "x"})).status_code == 404


@needs_pg
async def test_audit_failure_fails_the_change(store, app, client, redis, monkeypatch):
    ref = session_ref("sid-1")
    store.ingest([ev(id="e1", company="acme")], "9-0")
    as_user(app, role="admin")

    def broken(*args, **kwargs):
        raise RuntimeError("disk full")
    monkeypatch.setattr(store, "audit", broken)
    response = await client.post(f"{PREFIX}/sessions/{ref}/revoke", json={"reason": "x"})
    assert response.status_code == 503
    assert not await redis.exists(keys.revoked("acme", ref))


@needs_pg
async def test_viewer_cannot_change_anything(store, app, client, redis):
    ref = session_ref("sid-1")
    store.ingest([ev(id="e1", company="acme")], "9-0")
    as_user(app, role="viewer")
    assert (await client.post(f"{PREFIX}/sessions/{ref}/revoke", json={"reason": "x"})).status_code == 403
    assert (await client.post(f"{PREFIX}/events/e1/feedback", json={"verdict": "confirmed"})).status_code == 403
    assert not await redis.exists(keys.revoked("acme", ref))


@needs_pg
async def test_user_unblock_clears_lock_risk_and_misses(store, app, client, redis):
    store.ingest([ev(id="e1", company="acme", user="u-acme-c1")], "9-0")
    for key in (keys.lock("acme", "u-acme-c1"), keys.risk("acme", "u-acme-c1"), keys.object_miss("acme", "u-acme-c1")):
        await redis.set(key, "1")
    as_user(app, role="admin")
    assert (await client.post(f"{PREFIX}/users/u-acme-c1/unblock", json={"reason": "reviewed"})).status_code == 204
    assert not await redis.exists(keys.lock("acme", "u-acme-c1"), keys.risk("acme", "u-acme-c1"),
                                  keys.object_miss("acme", "u-acme-c1"))
    assert store.audit_list("acme", None, 1)[0]["action"] == "user.unblock"


@needs_pg
async def test_feedback_is_stored_and_audited(store, app, client):
    store.ingest([ev(id="e1", company="acme")], "9-0")
    as_user(app, role="admin")
    assert (await client.post(f"{PREFIX}/events/e1/feedback", json={"verdict": "false_positive"})).status_code == 204
    assert store.audit_list("acme", None, 1)[0]["action"] == "event.feedback"


@needs_pg
async def test_event_detail_lists_messages_and_revocation(store, app, client, redis):
    ref = session_ref("sid-1")
    store.ingest([ev(id="e1", company="acme", reasons=("ROLE_DENIED", "NOT_A_CODE"),
                     snapshot={"recent_ops": ["GET /me"]})], "9-0")
    await redis.set(keys.revoked("acme", ref), "1")
    as_user(app, role="viewer")
    body = (await client.get(f"{PREFIX}/events/e1")).json()
    assert body["messages"] == ["This role may not call this operation."]
    assert body["call_chain"] == ["GET /me"] and body["session_revoked"] is True


@needs_pg
async def test_summary_and_timeline_count_by_decision(store, app, client):
    store.ingest([ev(id="a", decision="block"), ev(id="b", decision="allow")], "9-0")
    as_user(app, role="viewer")
    summary = (await client.get(f"{PREFIX}/summary")).json()
    assert summary["totals"]["block"] == 1 and summary["totals"]["allow"] == 1
    assert summary["mode"] is None and summary["learning"] == "not_trained"
    buckets = (await client.get(f"{PREFIX}/timeline?minutes=60&bucket=10")).json()["buckets"]
    assert sum(b["block"] for b in buckets) == 1


@pytest.mark.parametrize("saved, shown", [(None, None), ("off", None), ("alert", "alert"), ("block", "block")])
async def test_summary_never_reports_a_mode_that_is_not_published(app, client, redis, saved, shown):
    as_user(app)
    if saved:
        await redis.hset(keys.settings("acme"), "mode", saved)
    assert (await client.get(f"{PREFIX}/summary")).json()["mode"] == shown
