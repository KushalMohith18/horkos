"""PR #19 review fixes. Real admin app, real login and CSRF, fakeredis. No dependency overrides."""
import asyncio
import contextlib
import sys
import time
import types
import uuid

import httpx
import psycopg
import pytest
from fastapi import APIRouter, Depends, Request

from admin import event_writer
from admin.app import create_app
from admin.auth import require_admin
from common import db, keys
from common.events import Event, session_ref
from common.rules import Rule
from tests.admin_signin import sign_in as full_sign_in, use_mfa_key

USERS = [{"username": f"{c}-{r}", "company": c, "role": r, "password": f"pw-{c}-{r}"}
         for c in ("acme", "globex") for r in ("admin", "viewer")]
SID = "sid-1"
REF = session_ref(SID)
API = "/admin/v1"
WRITES = [(f"/sessions/{REF}/revoke", {"reason": "r"}), (f"/sessions/{REF}/unblock", {"reason": "r"}),
          ("/users/u-acme-c1/unblock", {"reason": "r"}), ("/events/e1/feedback", {"verdict": "confirmed"})]


def ev(id="e1", company="acme", decision="block", **kw) -> str:
    kw.setdefault("ts", time.time())
    return Event(id=id, request_id="r1", company=company, user_id=f"u-{company}-c1", role="customer",
                 session_ref=REF, operation="GET /orders/{order_id}", decision=decision, reasons=["ROLE_DENIED"],
                 **kw).model_dump_json()


@pytest.fixture
def make_app(redis, tmp_path, monkeypatch, pg):
    use_mfa_key(monkeypatch, tmp_path)
    return lambda users=USERS: create_app(redis=redis, **pg.dsns(), users=users)


@pytest.fixture
def app(make_app):
    return make_app()


def browser(app, address="127.0.0.1"):
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=(address, 1)), base_url="https://admin")


async def sign_in(client, username, password=None):
    r = await full_sign_in(client, username, password or f"pw-{username}")
    if r.status_code == 200:
        client.headers["X-CSRF-Token"] = r.json()["csrf_token"]
    return r


def actions(store, company="acme"):
    return [r["action"] for r in store.audit_list(company, None, 200)]


def fail_next_commit(store, monkeypatch):
    """The real store, except that the next transaction is lost at commit time: nothing in it is kept."""
    real, armed = store.transaction, [True]

    @contextlib.contextmanager
    def transaction(*args, **kwargs):
        with real(*args, **kwargs) as c:
            yield c
            if armed:
                armed.clear()
                raise psycopg.OperationalError("disk I/O error")
    monkeypatch.setattr(store, "transaction", transaction)


async def run_writer(redis, store, until):
    task = asyncio.create_task(event_writer.run(redis, store))
    for _ in range(200):
        if await until():
            break
        await asyncio.sleep(0.05)
    task.cancel()
    assert await until()


# 1
async def test_stored_events_are_trimmed_so_the_backlog_stays_small(app, redis):
    ids = [await redis.xadd(keys.EVENTS, {"e": ev(id=f"e{i}")}) for i in range(5)]

    async def done():
        return app.state.store.position() == ids[-1] and await redis.xlen(keys.EVENTS) == 0
    await run_writer(redis, app.state.store, done)


# 2
async def test_failed_commit_changes_nothing_and_leaves_no_open_transaction(app, redis, monkeypatch):
    store = app.state.store
    store.ingest([ev()], "1-0")
    async with browser(app) as c:
        await sign_in(c, "acme-admin")
        fail_next_commit(store, monkeypatch)
        r = await c.post(f"{API}/sessions/{REF}/revoke", json={"reason": "r"})
        assert r.status_code == 503 and not await redis.exists(keys.revoked("acme", REF))
        assert store._conns[db.login_name(db.ADMIN_ROLE, "acme")].info.transaction_status == psycopg.pq.TransactionStatus.IDLE
        assert "session.revoke" not in actions(store)
        assert (await c.post(f"{API}/sessions/{REF}/revoke", json={"reason": "r"})).status_code == 204
        store.ingest([ev(id="e2")], "2-0")
        assert store.position() == "2-0"


async def test_redis_failure_is_503_and_audited_as_failed(app, redis, monkeypatch):
    app.state.store.ingest([ev()], "1-0")
    async with browser(app) as c:
        await sign_in(c, "acme-admin")
        real_set = redis.set

        async def down(name, *a, **kw):
            if ":rev:" in name:
                raise ConnectionError("redis down")
            return await real_set(name, *a, **kw)
        monkeypatch.setattr(redis, "set", down)
        assert (await c.post(f"{API}/sessions/{REF}/revoke", json={"reason": "r"})).status_code == 503
    assert actions(app.state.store)[:2] == ["session.revoke.failed", "session.revoke"]


# 3
async def test_a_record_the_database_cannot_hold_is_skipped_not_retried(app, redis):
    store = app.state.store
    await redis.xadd(keys.EVENTS, {"e": ev(id="huge", status=2**70)})
    last = await redis.xadd(keys.EVENTS, {"e": ev(id="good")})

    async def done():
        return store.position() == last
    await run_writer(redis, store, done)
    assert store.get_event("acme", "good") and store.get_event("acme", "huge") is None


# 4
async def test_later_router_modules_are_mounted_and_can_audit(make_app, monkeypatch):
    router = APIRouter()

    @router.post("/learning/train")
    async def post_train(request: Request, user=Depends(require_admin)):
        request.app.state.store.audit(user.company, user.username, "train", "model", "hash")
    monkeypatch.setitem(sys.modules, "admin.routes_learning", types.SimpleNamespace(router=router))
    monkeypatch.setattr("admin.app._optional", lambda name: name == "routes_learning")
    app = make_app()
    async with browser(app) as c:
        assert (await c.post(f"{API}/learning/train")).status_code == 401
        await sign_in(c, "acme-admin")
        assert (await c.post(f"{API}/learning/train")).status_code == 200
    assert actions(app.state.store)[0] == "train"


# 5
async def test_login_is_limited_per_address_across_usernames(app):
    async with browser(app) as c:
        codes = [(await sign_in(c, f"nobody{i}", "wrong-pass")).status_code for i in range(31)]
        assert codes == [401] * 30 + [429]
        assert (await sign_in(c, "acme-admin")).status_code == 429
    async with browser(app, "10.0.0.2") as other:  # and that address did not lock anyone else out
        assert (await sign_in(other, "acme-admin")).status_code == 200


# 6
async def test_blocks_and_auto_revocations_are_audited_once(app):
    store = app.state.store
    batch = [ev(id="b"), ev(id="a", decision="allow"), ev(id="ob", decision="allow")]
    store.ingest(batch, "1-0")
    store.ingest(batch + [ev(id="ob", kind="outcome"), ev(id="a", kind="outcome", decision="allow")], "2-0")
    store.ingest([ev(id="v", decision="revoke"), ev(id="ob", kind="outcome")], "3-0")
    rows = store.audit_list("acme", None, 50)
    assert [(r["actor"], r["action"], r["target"]) for r in rows] == [
        ("gateway", "session.auto_revoke", "event:v"), ("gateway", "request.block", "event:ob"),
        ("gateway", "request.block", "event:b")]
    assert store.audit_list("globex", None, 50) == []


async def test_login_failed_login_and_logout_are_audited(app):
    async with browser(app) as c:
        await sign_in(c, "acme-admin", "wrong-pass")
        await sign_in(c, "acme-admin")
        assert (await c.post(f"{API}/auth/logout")).status_code == 204
    assert actions(app.state.store) == ["auth.logout", "auth.login", "auth.mfa_enrolled",
                                        "auth.password_changed", "auth.login_failed"]
    assert actions(app.state.store, "globex") == []


# 7
async def test_sessions_do_not_survive_a_restart_with_changed_users(make_app):
    async with browser(make_app()) as c:
        await sign_in(c, "acme-admin")
        cookie = c.cookies.get("__Host-horkos_session")
    demoted = [dict(USERS[0], role="viewer"), *USERS[1:]]
    async with browser(make_app(demoted)) as c:
        c.cookies.set("__Host-horkos_session", cookie)
        assert (await c.get(f"{API}/auth/me")).status_code == 401


# 8
async def test_user_unblock_resets_the_revocation_count(app, redis, monkeypatch):
    monkeypatch.setattr("admin.routes_timeline._lift", lambda *a: None)  # PostgreSQL part: test_unblock_lifted_at.py
    app.state.store.ingest([ev()], "1-0")
    await redis.set(keys.revocations("acme", "u-acme-c1"), "2")
    async with browser(app) as c:
        await sign_in(c, "acme-admin")
        assert (await c.post(f"{API}/users/u-acme-c1/unblock", json={"reason": "r"})).status_code == 204
    assert not await redis.exists(keys.revocations("acme", "u-acme-c1"))


# 9 and 10
async def test_out_of_range_cursors_are_422_not_500(app):
    async with browser(app) as c:
        await sign_in(c, "acme-viewer")
        for url in (f"/audit?before={'9' * 30}", "/events?before=nan", "/events?before=abc"):
            assert (await c.get(API + url)).status_code == 422, url


async def test_paging_skips_no_ties_and_never_splits_a_group(app):
    minute = time.time() // 60 * 60 - 600
    tied = [ev(id=f"t{i}", decision="allow", ts=minute + 30) for i in range(3)]
    # one group (same minute) with another item between its two events, and one event a minute earlier
    rest = [ev(id="g1", ts=minute + 50), ev(id="g2", ts=minute + 10), ev(id="old", ts=minute - 1)]
    app.state.store.ingest(tied + rest, "1-0")
    async with browser(app) as c:
        await sign_in(c, "acme-viewer")
        items, cursor = [], None
        while True:
            params = {"limit": 1, **({"before": cursor} if cursor else {})}
            page = (await c.get(f"{API}/events", params=params)).json()
            items += page["items"]
            cursor = page["next"]
            if cursor is None:
                break
    assert [(i["id"], i["count"]) for i in items] == [("g1", 2), ("t2", 1), ("t1", 1), ("t0", 1), ("old", 1)]


# 11
async def test_admin_keys_come_from_common_keys(app, redis):
    async with browser(app) as c:
        await sign_in(c, "acme-admin")
    found = sorted([k async for k in redis.scan_iter("h:admin:*")])
    assert keys.admin_login("user", "acme-admin") in found and keys.admin_login("ip", "127.0.0.1") in found
    assert keys.admin_login("userip", "acme-admin|127.0.0.1") in found
    assert len(found) == 4  # three login counters and the session; no account state lives in Redis


# 12
@pytest.mark.parametrize("path,body", WRITES)
async def test_real_writes_need_a_session_csrf_the_admin_role_and_the_right_company(app, redis, path, body):
    app.state.store.ingest([ev()], "1-0")
    async with browser(app) as c:
        assert (await c.post(API + path, json=body)).status_code == 401
        await sign_in(c, "acme-admin")
        del c.headers["X-CSRF-Token"]
        assert (await c.post(API + path, json=body)).status_code == 403
        await sign_in(c, "acme-viewer")
        assert (await c.post(API + path, json=body)).status_code == 403
        await sign_in(c, "globex-admin")
        assert (await c.post(API + path, json=body)).status_code == 404
    assert not await redis.exists(keys.revoked("acme", REF), keys.revoked("globex", REF))


async def test_events_and_audit_lists_show_only_own_company(app):
    app.state.store.ingest([ev(id="mine"), ev(id="theirs", company="globex")], "1-0")
    async with browser(app) as c:
        await sign_in(c, "globex-viewer")
        assert [i["id"] for i in (await c.get(f"{API}/events")).json()["items"]] == ["theirs"]
        targets = {r["target"] for r in (await c.get(f"{API}/audit")).json()["items"]}
    assert targets == {"event:theirs", "user:globex-viewer"}


async def test_revoke_and_unblock_take_effect_at_the_gateway(app, redis, client, publish, token, monkeypatch):
    monkeypatch.setattr("admin.routes_timeline._lift", lambda *a: None)  # PostgreSQL part: test_unblock_lifted_at.py
    await publish([Rule(operation="GET /me", method="GET", path="/me", roles=["customer"], sensitivity="normal",
                        approved=True)], company="acme", mode="alert")
    auth = {"Authorization": f"Bearer {token(sid=SID, jti=uuid.uuid4().hex)}"}
    app.state.store.ingest([ev()], "1-0")
    assert (await client.get("/me", headers=auth)).status_code == 200
    async with browser(app) as c:
        await sign_in(c, "acme-admin")
        assert (await c.post(f"{API}/sessions/{REF}/revoke", json={"reason": "r"})).status_code == 204
        assert (await client.get("/me", headers=auth)).status_code == 401
        assert (await c.post(f"{API}/sessions/{REF}/unblock", json={"reason": "r"})).status_code == 204
        assert (await client.get("/me", headers=auth)).status_code == 200
    assert actions(app.state.store)[0] == "session.unblock"
