"""#158: an admin session revoke survives Redis loss and is restored by the rebuild. Real admin app, real login and CSRF,
fakeredis, in process. No Docker."""
import asyncio
import time
from contextlib import asynccontextmanager

import httpx
import pytest

from admin import routes_rules, routes_timeline
from admin.app import create_app
from admin.store import Unavailable
from common import keys
from common.events import Event, session_ref
from gateway import rebuild
from tests.admin_signin import sign_in as full_sign_in, use_mfa_key

USERS = [{"username": f"{c}-admin", "company": c, "role": "admin", "password": f"pw-{c}-admin"}
         for c in ("acme", "globex")]
SID = "sid-158"
REF = session_ref(SID)
API = "/admin/v1"


def ev() -> str:
    return Event(id="e1", request_id="r1", company="acme", user_id="u-acme-c1", role="customer", session_ref=REF,
                 operation="GET /orders/{order_id}", decision="block", reasons=["ROLE_DENIED"],
                 ts=time.time()).model_dump_json()


@pytest.fixture
def app(redis, tmp_path, monkeypatch, pg):
    use_mfa_key(monkeypatch, tmp_path)
    return create_app(redis=redis, **pg.dsns(), users=USERS)


def browser(app):
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=("127.0.0.1", 1)), base_url="https://admin")


@asynccontextmanager
async def admin_client(app, username):
    async with browser(app) as c:
        r = await full_sign_in(c, username, f"pw-{username}")
        assert r.status_code == 200, r.text
        c.headers["X-CSRF-Token"] = r.json()["csrf_token"]
        yield c


def audit_actions(store, company):
    return [r["action"] for r in store.audit_list(company, None, 200)]


async def test_manual_revoke_survives_redis_wipe_and_rebuild(app, redis):
    await routes_rules.on_startup(app)
    app.state.store.ingest([ev()], "1-0")
    async with admin_client(app, "acme-admin") as c:
        assert (await c.post(f"{API}/sessions/{REF}/revoke", json={"reason": "stolen"})).status_code == 204
    assert "session.revoke" in audit_actions(app.state.store, "acme")
    await redis.flushall()                              # full Redis loss, the gateway starts without its keys
    await routes_rules.repair(app)                      # the rebuild before the gateway serves again
    assert 0 < await redis.ttl(keys.revoked("acme", REF)) <= routes_timeline.SESSION_TTL


async def test_manual_revoke_survives_partial_redis_loss(app, redis):
    await routes_rules.on_startup(app)
    app.state.store.ingest([ev()], "1-0")
    async with admin_client(app, "acme-admin") as c:
        assert (await c.post(f"{API}/sessions/{REF}/revoke", json={"reason": "stolen"})).status_code == 204
    await redis.delete(keys.revoked("acme", REF), keys.routes())   # the revoke key and the route table lost
    await routes_rules.repair(app)
    assert 0 < await redis.ttl(keys.revoked("acme", REF)) <= routes_timeline.SESSION_TTL


async def test_unblocked_session_is_not_restored_by_rebuild(app, redis):
    await routes_rules.on_startup(app)
    app.state.store.ingest([ev()], "1-0")
    async with admin_client(app, "acme-admin") as c:
        assert (await c.post(f"{API}/sessions/{REF}/revoke", json={"reason": "r"})).status_code == 204
        assert (await c.post(f"{API}/sessions/{REF}/unblock", json={"reason": "r"})).status_code == 204
    await redis.flushall()
    await routes_rules.repair(app)
    assert not await redis.exists(keys.revoked("acme", REF))


async def test_database_error_on_revoke_answers_503_and_sets_nothing(app, redis, monkeypatch):
    app.state.store.ingest([ev()], "1-0")
    store = app.state.store
    async with admin_client(app, "acme-admin") as c:
        def broken_transaction(*args, **kwargs):
            raise Unavailable()
        with monkeypatch.context() as broken:  # after sign-in, which also writes
            broken.setattr(store, "transaction", broken_transaction)
            assert (await c.post(f"{API}/sessions/{REF}/revoke", json={"reason": "r"})).status_code == 503
    assert not await redis.exists(keys.revoked("acme", REF))
    assert "session.revoke" not in audit_actions(store, "acme")


async def test_redis_failure_on_revoke_writes_no_row_and_retry_is_restored(app, redis, fake_pg, monkeypatch):
    await routes_rules.on_startup(app)
    app.state.store.ingest([ev()], "1-0")
    real_set = redis.set

    async def down(name, *a, **kw):
        if ":rev:" in name:
            raise ConnectionError("redis down")
        return await real_set(name, *a, **kw)
    monkeypatch.setattr(redis, "set", down)
    async with admin_client(app, "acme-admin") as c:
        assert (await c.post(f"{API}/sessions/{REF}/revoke", json={"reason": "r"})).status_code == 503
        assert fake_pg.revocations == []                                  # Redis is set first, so no row yet
        assert "session.revoke" in audit_actions(app.state.store, "acme")   # the record is kept
        monkeypatch.setattr(redis, "set", real_set)
        assert (await c.post(f"{API}/sessions/{REF}/revoke", json={"reason": "r"})).status_code == 204
    assert [row[1] for row in fake_pg.revocations] == [REF]
    await redis.flushall()
    await routes_rules.repair(app)
    assert await redis.exists(keys.revoked("acme", REF))


async def test_postgres_down_on_revoke_refuses_session_now_and_answers_503(app, redis, fake_pg):
    app.state.store.ingest([ev()], "1-0")
    async with admin_client(app, "acme-admin") as c:
        fake_pg.down = True
        assert (await c.post(f"{API}/sessions/{REF}/revoke", json={"reason": "stolen"})).status_code == 503
    assert await redis.exists(keys.revoked("acme", REF))             # refused at once, not left usable
    assert audit_actions(app.state.store, "acme")[:2] == ["session.revoke.failed", "session.revoke"]
    assert fake_pg.revocations == []


async def test_admin_revoke_row_is_restored_by_gateway_rebuild_and_scoped_to_company(app, redis, fake_pg):
    app.state.store.ingest([ev()], "1-0")
    async with admin_client(app, "acme-admin") as c:
        assert (await c.post(f"{API}/sessions/{REF}/revoke", json={"reason": "stolen"})).status_code == 204
    assert [(row[0], row[1]) for row in fake_pg.revocations] == [("acme", REF)]
    await redis.flushall()
    await rebuild._rebuild(redis, "acme", "run-158")
    assert 0 < await redis.ttl(keys.revoked("acme", REF)) <= routes_timeline.SESSION_TTL
    await rebuild._rebuild(redis, "globex", "run-158")
    assert not await redis.exists(keys.revoked("globex", REF))


async def test_revoke_is_scoped_to_the_admin_company(app, redis):
    app.state.store.ingest([ev()], "1-0")
    async with admin_client(app, "globex-admin") as c:
        assert (await c.post(f"{API}/sessions/{REF}/revoke", json={"reason": "r"})).status_code == 404
    assert not await redis.exists(keys.revoked("acme", REF), keys.revoked("globex", REF))
    assert "session.revoke" not in audit_actions(app.state.store, "acme")


async def test_manual_revoke_survives_loss_of_only_the_revoke_key(app, redis):
    await routes_rules.on_startup(app)
    app.state.store.ingest([ev()], "1-0")
    async with admin_client(app, "acme-admin") as c:
        assert (await c.post(f"{API}/sessions/{REF}/revoke", json={"reason": "stolen"})).status_code == 204
    await redis.delete(keys.revoked("acme", REF))          # only the revoke key lost
    assert await redis.exists(keys.routes(), keys.rules("acme"), keys.rules("globex"))
    assert await redis.hexists(keys.settings("acme"), "mode")
    await routes_rules.repair(app)
    assert 0 < await redis.ttl(keys.revoked("acme", REF)) <= routes_timeline.SESSION_TTL


def auto_revoke(store, sid: str, user: str, ts: float) -> None:
    store._apply(Event(request_id=sid, company="acme", user_id=user, role="customer", session_ref=sid,
                       operation="GET /orders/{order_id}", decision="revoke", ts=ts).model_dump_json(), f"{sid}:{ts}")


async def test_user_lock_survives_loss_of_only_the_lock_key(app, redis):
    await routes_rules.on_startup(app)
    now = time.time()
    auto_revoke(app.state.store, "s-a", "u-acme-c1", now - 100)
    auto_revoke(app.state.store, "s-b", "u-acme-c1", now - 50)   # second revocation within the hour: locked
    await routes_rules.repair(app)
    assert 0 < await redis.ttl(keys.lock("acme", "u-acme-c1")) <= keys.LOCK_TTL
    await redis.delete(keys.lock("acme", "u-acme-c1"))     # only the lock key lost
    assert await redis.exists(keys.routes(), keys.rules("acme"), keys.rules("globex"))
    assert await redis.hexists(keys.settings("acme"), "mode")
    await routes_rules.repair(app)
    assert 0 < await redis.ttl(keys.lock("acme", "u-acme-c1")) <= keys.LOCK_TTL


async def test_unblock_during_restore_is_not_undone(app, redis, monkeypatch):
    await routes_rules.on_startup(app)
    app.state.store.ingest([ev()], "1-0")
    async with admin_client(app, "acme-admin") as c:
        assert (await c.post(f"{API}/sessions/{REF}/revoke", json={"reason": "r"})).status_code == 204
        await redis.delete(keys.revoked("acme", REF))      # lost, so the sweep restores it
        entered, release = asyncio.Event(), asyncio.Event()
        real_set = redis.set

        async def slow_set(name, *a, **kw):
            if ":rev:" in name and not entered.is_set():
                entered.set()
                await release.wait()                       # the sweep is mid-restore here
            return await real_set(name, *a, **kw)
        monkeypatch.setattr(redis, "set", slow_set)
        sweep = asyncio.create_task(routes_rules.repair(app))
        await entered.wait()
        unblock = asyncio.create_task(c.post(f"{API}/sessions/{REF}/unblock", json={"reason": "r"}))
        await asyncio.sleep(0.05)
        release.set()
        await sweep
        assert (await unblock).status_code == 204
    assert "session.unblock" in audit_actions(app.state.store, "acme")
    assert not await redis.exists(keys.revoked("acme", REF))
