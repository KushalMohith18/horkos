"""GET /settings and PUT /settings/mode: block needs every rule approved, shadow keys clear, audited. In process, fakeredis."""
import json
import time

import fakeredis
import httpx
import pytest
from fastapi import Request

from admin import auth, routes_rules
from admin.app import create_app
from common import keys

P = "/admin/v1"
ADMIN = auth.User("a1", "acme", "admin")


def _rules(approved: bool) -> str:
    return json.dumps([{"operation": "GET /orders", "approved": approved}, {"operation": "POST /orders",
                                                                              "approved": True}])


def _as(user: auth.User, mfa_at: int | None = None):
    """Stands in for the session check (tested in test_admin_auth.py). mfa_at=0 means no fresh code."""
    async def override(request: Request) -> auth.User:
        request.state.session = {"mfa_at": int(time.time()) if mfa_at is None else mfa_at}
        return user
    return override


@pytest.fixture
def redis_store():
    return fakeredis.FakeAsyncRedis(decode_responses=True)


@pytest.fixture
def app(redis_store, tmp_path, monkeypatch):
    monkeypatch.setenv("DASHBOARD_DIR", str(tmp_path / "no-dashboard"))
    app = create_app(redis=redis_store, db_path=str(tmp_path / "s.db"), users=[])
    app.state.store.conn.executescript(routes_rules.SCHEMA)  # on_startup would also publish rules
    app.dependency_overrides[auth.require_user] = _as(ADMIN)
    return app


@pytest.fixture
async def client(app):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://admin.test") as c:
        yield c


def _audit(app, company="acme") -> list[str]:
    return [r["action"] for r in app.state.store.audit_list(company, None, 100)]


async def test_settings_reports_no_mode_and_not_approved_when_nothing_is_published(client):
    r = await client.get(P + "/settings")
    assert r.status_code == 200
    assert r.json() == {"mode": None, "all_approved": False}


@pytest.mark.parametrize("stored", ["off", ""])
async def test_settings_reports_no_mode_for_an_invalid_stored_mode(client, redis_store, stored):
    await redis_store.hset(keys.settings("acme"), "mode", stored)
    assert (await client.get(P + "/settings")).json()["mode"] is None


async def test_block_is_refused_while_a_rule_is_unapproved(client, app, redis_store):
    await redis_store.set(keys.rules("acme"), _rules(approved=False))
    r = await client.put(P + "/settings/mode", json={"mode": "block"})
    assert r.status_code == 409
    assert (await client.get(P + "/settings")).json()["mode"] is None
    assert "settings.mode" not in _audit(app)


async def test_block_is_refused_when_nothing_is_published(client):
    assert (await client.put(P + "/settings/mode", json={"mode": "block"})).status_code == 409


async def test_block_with_every_rule_approved_clears_shadow_keys_and_is_audited(client, app, redis_store):
    await redis_store.set(keys.rules("acme"), _rules(approved=True))
    await redis_store.set(keys.shadow("h:acme:rl:u1:x"), "3")
    await redis_store.set("h:globex:shadow:keep", "1")  # another company's shadow data stays
    r = await client.put(P + "/settings/mode", json={"mode": "block"})
    assert r.status_code == 200
    assert r.json() == {"mode": "block", "all_approved": True}
    assert await redis_store.hget(keys.settings("acme"), "mode") == "block"
    assert await redis_store.hget(keys.settings("acme"), "config_version") == "1"
    assert await redis_store.exists(keys.shadow("h:acme:rl:u1:x")) == 0
    assert await redis_store.exists("h:globex:shadow:keep") == 1
    assert "settings.mode" in _audit(app)
    stored = app.state.store.conn.execute("SELECT mode FROM company_mode WHERE company = 'acme'").fetchone()
    assert stored == ("block",)     # what a restart republishes


async def test_back_to_alert_needs_no_approval_and_keeps_shadow_keys(client, redis_store):
    await redis_store.hset(keys.settings("acme"), "mode", "block")
    await redis_store.set(keys.shadow("h:acme:rl:u1:x"), "3")
    r = await client.put(P + "/settings/mode", json={"mode": "alert"})
    assert r.status_code == 200
    assert await redis_store.hget(keys.settings("acme"), "mode") == "alert"
    assert await redis_store.exists(keys.shadow("h:acme:rl:u1:x")) == 1


async def test_unknown_mode_is_refused(client):
    assert (await client.put(P + "/settings/mode", json={"mode": "off"})).status_code == 422


async def test_viewer_cannot_change_mode(app, client, redis_store):
    app.dependency_overrides[auth.require_user] = _as(auth.User("v1", "acme", "viewer"))
    assert (await client.put(P + "/settings/mode", json={"mode": "alert"})).status_code == 403
    assert "auth.role_refused" in _audit(app)


async def test_failed_shadow_clear_leaves_the_mode_alert(client, app, redis_store, monkeypatch):
    await redis_store.set(keys.rules("acme"), _rules(approved=True))
    await redis_store.set(keys.shadow("h:acme:rl:u1:x"), "3")

    async def broken(*args, **kwargs):
        raise ConnectionError("redis down")

    monkeypatch.setattr(redis_store, "delete", broken)
    r = await client.put(P + "/settings/mode", json={"mode": "block"})
    assert r.status_code == 503
    assert await redis_store.hget(keys.settings("acme"), "mode") is None
    assert "settings.mode.failed" in _audit(app)


async def test_mode_change_without_fresh_code_is_refused(app, client):
    app.dependency_overrides[auth.require_user] = _as(ADMIN, mfa_at=0)
    r = await client.put(P + "/settings/mode", json={"mode": "alert"})
    assert r.status_code == 403
    assert r.json() == {"error": "fresh code required"}


async def test_failed_audit_leaves_the_mode_unchanged(client, app, redis_store):
    await redis_store.set(keys.rules("acme"), _rules(approved=True))

    def broken(*args, **kwargs):
        raise RuntimeError("disk full")

    app.state.store.audit = broken
    r = await client.put(P + "/settings/mode", json={"mode": "block"})
    assert r.status_code == 503
    assert await redis_store.hget(keys.settings("acme"), "mode") is None


async def test_failed_stored_block_write_leaves_redis_mode_unchanged(client, app, redis_store, monkeypatch):
    from admin import routes_settings
    await redis_store.hset(keys.settings("acme"), "mode", "alert")

    async def approved(*_args):
        return True

    def fail(*_args):
        raise RuntimeError("disk full")
    monkeypatch.setattr(routes_settings, "_all_approved", approved)
    monkeypatch.setattr(routes_settings, "save_mode", fail)
    r = await client.put(P + "/settings/mode", json={"mode": "block"})
    assert r.status_code == 503
    assert await redis_store.hget(keys.settings("acme"), "mode") == "alert"
    assert "settings.mode.failed" in _audit(app)


async def test_failed_switch_to_alert_keeps_block_stored(client, app, redis_store, monkeypatch):
    from admin import routes_settings
    routes_settings.save_mode(app.state.store, "acme", "block")
    await redis_store.hset(keys.settings("acme"), "mode", "block")

    async def fail(*_args, **_kwargs):
        raise RuntimeError("redis down")
    monkeypatch.setattr(redis_store, "hset", fail)
    r = await client.put(P + "/settings/mode", json={"mode": "alert"})
    assert r.status_code == 503
    stored = app.state.store.conn.execute("SELECT mode FROM company_mode WHERE company = 'acme'").fetchone()
    assert stored == ("block",)   # a restore after lost Redis data must not weaken the live mode


async def test_failed_stored_alert_write_puts_block_back_in_redis(client, app, redis_store, monkeypatch):
    from admin import routes_settings
    routes_settings.save_mode(app.state.store, "acme", "block")
    await redis_store.hset(keys.settings("acme"), "mode", "block")

    def fail(*_args):
        raise RuntimeError("disk full")
    monkeypatch.setattr(routes_settings, "save_mode", fail)
    r = await client.put(P + "/settings/mode", json={"mode": "alert"})
    assert r.status_code == 503
    assert await redis_store.hget(keys.settings("acme"), "mode") == "block"   # the 503 matches the live mode
    assert "settings.mode.failed" in _audit(app)


SIGNALS = P + "/settings/signals"


async def test_signals_viewer_cannot_change(app, client, redis_store):
    app.dependency_overrides[auth.require_user] = _as(auth.User("v1", "acme", "viewer"))
    r = await client.put(SIGNALS, json={"device_signals": True, "signals_retention_days": 7})
    assert r.status_code == 403
    assert await redis_store.hget(keys.settings("acme"), "device_signals") is None
    assert "auth.role_refused" in _audit(app)


async def test_signals_change_without_fresh_code_is_refused(app, client, redis_store):
    app.dependency_overrides[auth.require_user] = _as(ADMIN, mfa_at=0)
    r = await client.put(SIGNALS, json={"device_signals": True, "signals_retention_days": 7})
    assert r.status_code == 403
    assert r.json() == {"error": "fresh code required"}
    assert await redis_store.hget(keys.settings("acme"), "device_signals") is None


@pytest.mark.parametrize("body", [
    {"device_signals": True, "signals_retention_days": 0},
    {"device_signals": True, "signals_retention_days": 91},
    {"device_signals": True},
    {"device_signals": "maybe", "signals_retention_days": 7},
])
async def test_signals_invalid_body_is_422(client, redis_store, body):
    assert (await client.put(SIGNALS, json=body)).status_code == 422
    assert await redis_store.hget(keys.settings("acme"), "device_signals") is None


async def test_signals_enable_stores_consent_and_is_audited(client, app, redis_store):
    r = await client.put(SIGNALS, json={"device_signals": True, "signals_retention_days": 14})
    assert r.status_code == 200
    assert r.json() == {"device_signals": True, "signals_retention_days": 14}
    assert await redis_store.hget(keys.settings("acme"), "device_signals") == "1"
    assert await redis_store.hget(keys.settings("acme"), "signals_retention_days") == "14"
    assert await redis_store.hget(keys.settings("acme"), "config_version") == "1"
    assert "settings.signals" in _audit(app)


async def test_signals_withdraw_deletes_only_this_companys_keys(client, app, redis_store):
    await redis_store.hset(keys.settings("acme"), "device_signals", "1")
    await redis_store.hset(keys.signals("acme", "u1"), "device", "x")
    await redis_store.hset(keys.signals("acme", "u2"), "device", "x")
    await redis_store.hset(keys.signals("globex", "u1"), "device", "x")
    r = await client.put(SIGNALS, json={"device_signals": False, "signals_retention_days": 7})
    assert r.status_code == 200
    assert await redis_store.keys("h:acme:sig:*") == []
    assert await redis_store.exists(keys.signals("globex", "u1")) == 1
    assert await redis_store.hget(keys.settings("acme"), "device_signals") == "0"


async def test_signals_shorter_retention_expires_stored_keys(client, redis_store):
    await redis_store.hset(keys.signals("acme", "u1"), "device", "x")
    await redis_store.expire(keys.signals("acme", "u1"), 90 * 86400)
    r = await client.put(SIGNALS, json={"device_signals": True, "signals_retention_days": 1})
    assert r.status_code == 200
    ttl = await redis_store.ttl(keys.signals("acme", "u1"))
    assert 0 < ttl <= 86400, "existing keys must follow the new retention, not keep their old TTL"


async def test_signals_failed_store_write_is_503_and_audited(client, app, redis_store, monkeypatch):
    async def broken(*args, **kwargs):
        raise ConnectionError("redis down")

    monkeypatch.setattr(redis_store, "hset", broken)
    r = await client.put(SIGNALS, json={"device_signals": True, "signals_retention_days": 7})
    assert r.status_code == 503
    assert "settings.signals.failed" in _audit(app)


async def test_signals_failed_audit_is_503_and_changes_nothing(client, app, redis_store, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("audit down")

    monkeypatch.setattr(app.state.store, "audit", broken)
    r = await client.put(SIGNALS, json={"device_signals": True, "signals_retention_days": 7})
    assert r.status_code == 503
    assert await redis_store.hget(keys.settings("acme"), "device_signals") is None
