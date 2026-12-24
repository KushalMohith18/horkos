"""Ticket #59 live-run criteria through both services: the admin PUT /settings/signals and the gateway request path,
sharing one fakeredis store. In process, no Docker. Proves consent set in the admin service gates the gateway's
writes, the stored key TTL equals signals_retention_days, withdrawing consent through the admin path deletes the
keys, and the gateway never blocks a request because of the signals check.
"""

import time

import httpx
import pytest
from fastapi import Request

from admin import auth
from admin.app import create_app as admin_app
from admin import routes_rules
from common import keys
from common.rules import Rule

pytest.importorskip("gateway.checks.signals")

DAY = 86400
SIGNALS = "/admin/v1/settings/signals"
USER = "u-acme-c1"
ME = Rule(operation="GET /me", method="GET", path="/me", roles=["customer"], sensitivity="normal", approved=True)
ADMIN = auth.User("a1", "acme", "admin")

@pytest.fixture(autouse=True)
def signals_secret(tmp_path, monkeypatch):
    (tmp_path / "signals_hmac").write_bytes(b"qa59-admin-gateway-secret-0123456789")
    monkeypatch.setenv("HORKOS_SECRETS_DIR", str(tmp_path))

@pytest.fixture
async def admin_client(redis, tmp_path, monkeypatch):
    monkeypatch.setenv("DASHBOARD_DIR", str(tmp_path / "no-dashboard"))
    app = admin_app(redis=redis, db_path=str(tmp_path / "s.db"), users=[])
    app.state.store.conn.executescript(routes_rules.SCHEMA)

    async def override(request: Request):
        request.state.session = {"mfa_at": int(time.time())}
        return ADMIN

    app.dependency_overrides[auth.require_user] = override
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://admin") as c:
        yield c

async def _request(client, token, ua):
    return await client.get("/me", headers={"Authorization": f"Bearer {token()}", "User-Agent": ua})

async def test_admin_consent_makes_gateway_write_key_with_retention_ttl(client, admin_client, publish, token, redis):
    await publish([ME], company="acme", mode="block")
    r = await admin_client.put(SIGNALS, json={"device_signals": True, "signals_retention_days": 14})
    assert r.status_code == 200
    assert (await _request(client, token, "UA/1.0")).status_code == 200
    ttl = await redis.ttl(keys.signals("acme", USER))
    assert 13 * DAY < ttl <= 14 * DAY, "the key must expire after the retention the admin set"

async def test_admin_withdraw_deletes_keys_and_gateway_writes_nothing_after(client, admin_client, publish, token,
                                                                            redis):
    await publish([ME], company="acme", mode="block")
    await admin_client.put(SIGNALS, json={"device_signals": True, "signals_retention_days": 7})
    assert (await _request(client, token, "UA/1.0")).status_code == 200
    assert await redis.exists(keys.signals("acme", USER)) == 1

    r = await admin_client.put(SIGNALS, json={"device_signals": False, "signals_retention_days": 7})
    assert r.status_code == 200
    assert await redis.keys("h:acme:sig:*") == []

    # A changed device after withdrawal: still answered 200, and nothing is written.
    assert (await _request(client, token, "OtherBrowser/2.0")).status_code == 200
    assert await redis.keys("h:acme:sig:*") == []

async def test_gateway_request_is_never_blocked_by_signals_check(client, admin_client, publish, token, redis):
    await publish([ME], company="acme", mode="block")
    await admin_client.put(SIGNALS, json={"device_signals": True, "signals_retention_days": 7})
    assert (await _request(client, token, "UA/1.0")).status_code == 200
    # A changed device with consent still gives 200, in block mode too.
    assert (await _request(client, token, "OtherBrowser/2.0")).status_code == 200
