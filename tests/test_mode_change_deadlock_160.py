"""#160: a mode change must not deadlock on rules_lock. Every call is bounded by asyncio.wait_for, so a regression
fails in seconds instead of hanging the run. In process, fakeredis, no Docker."""
import asyncio
import json

import fakeredis
import httpx
import pytest
from fastapi import Request

from admin import auth, routes_rules
from admin.app import create_app
from common import keys

P = "/admin/v1"
ADMIN = auth.User("a1", "acme", "admin")
LIMIT = 5  # seconds; a deadlocked request never answers, so this turns the hang into a failure


def _rules(approved: bool) -> str:
    return json.dumps([{"operation": "GET /orders", "approved": approved}, {"operation": "POST /orders",
                                                                              "approved": True}])


def _as(user: auth.User):
    async def override(request: Request) -> auth.User:
        request.state.session = {"mfa_at": 1 << 40}  # fresh code, so only the lock is under test
        return user
    return override


@pytest.fixture
def redis_store():
    return fakeredis.FakeAsyncRedis(decode_responses=True)


@pytest.fixture
def app(redis_store, tmp_path, monkeypatch):
    monkeypatch.setenv("DASHBOARD_DIR", str(tmp_path / "no-dashboard"))
    app = create_app(redis=redis_store, db_path=str(tmp_path / "m.db"), users=[])
    app.state.store.conn.executescript(routes_rules.SCHEMA)
    app.dependency_overrides[auth.require_user] = _as(ADMIN)
    return app


@pytest.fixture
async def client(app):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://admin.test") as c:
        yield c


async def test_mode_block_and_back_to_alert_answer_without_hanging(client, redis_store):
    await redis_store.set(keys.rules("acme"), _rules(approved=True))
    r = await asyncio.wait_for(client.put(P + "/settings/mode", json={"mode": "block"}), LIMIT)
    assert r.status_code == 200
    assert r.json() == {"mode": "block", "all_approved": True}
    r = await asyncio.wait_for(client.put(P + "/settings/mode", json={"mode": "alert"}), LIMIT)
    assert r.status_code == 200
    assert await redis_store.hget(keys.settings("acme"), "mode") == "alert"


async def test_mode_refusal_by_the_gate_answers_without_hanging(client, redis_store):
    await redis_store.set(keys.rules("acme"), _rules(approved=False))
    r = await asyncio.wait_for(client.put(P + "/settings/mode", json={"mode": "block"}), LIMIT)
    assert r.status_code == 409


async def test_mode_change_waits_for_the_lock_then_completes(app, client, redis_store):
    """The gate and the write share one critical section: while another writer holds rules_lock the change waits,
    and once it is released the change completes exactly once, with no self-wait."""
    await redis_store.set(keys.rules("acme"), _rules(approved=True))
    await app.state.rules_lock.acquire()
    try:
        task = asyncio.ensure_future(client.put(P + "/settings/mode", json={"mode": "block"}))
        await asyncio.sleep(0.2)
        assert not task.done()
    finally:
        app.state.rules_lock.release()
    r = await asyncio.wait_for(task, LIMIT)
    assert r.status_code == 200
    assert await redis_store.hget(keys.settings("acme"), "mode") == "block"


async def test_mode_change_is_not_blocked_by_its_own_lock_on_repeat(client, redis_store):
    """Repeated changes in a row: a second call that re-enters the lock would hang on the second request."""
    await redis_store.set(keys.rules("acme"), _rules(approved=True))
    for mode in ("block", "alert", "block"):
        r = await asyncio.wait_for(client.put(P + "/settings/mode", json={"mode": mode}), LIMIT)
        assert r.status_code == 200, mode
