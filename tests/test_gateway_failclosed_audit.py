"""Every fail-closed refusal (issue #28, decision D23) leaves a decision event with CHECK_FAILED and status 503.

The event is the audit trail for the refusal. It must hold no token, no body and no raw sid.
In process with fakeredis and a counting fake upstream; no Docker.
"""
import json

import httpx
import pytest

from common import keys
from common.events import Event
from common.rules import Rule
from gateway.app import create_app

HMAC = b"failclosed-audit-hmac"
CART = Rule(operation="GET /cart", method="GET", path="/cart", roles=["customer"], approved=True)
PRODUCTS = Rule(operation="GET /products", method="GET", path="/products", public=True,
                sensitivity="public_read", approved=True)
ROUTES = [CART, PRODUCTS]


@pytest.fixture
async def gw(redis, keypair, monkeypatch):
    monkeypatch.setenv("HORKOS_CHECK_TIMEOUT_MS", "2000")
    upstream = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda request: httpx.Response(200, json={"ok": True})),
        base_url="http://demo_api")
    app = create_app(redis=redis, upstream=upstream, public_key=keypair[1], hmac_key=HMAC)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as c:
        yield c
    await upstream.aclose()


async def seed(redis):
    data = json.dumps([r.model_dump() for r in ROUTES])
    await redis.set(keys.routes(), data)
    await redis.set(keys.rules("acme"), data)
    await redis.hset(keys.settings("acme"), mapping={"mode": "block", "config_version": "1"})


async def events(redis):
    entries = await redis.xrange(keys.EVENTS)
    return [Event.model_validate_json(fields["e"]) for _, fields in entries]


async def test_refusal_writes_check_failed_event_with_503(gw, redis, token):
    await seed(redis)
    await redis.delete(keys.settings("acme"))
    sent = token()
    r = await gw.get("/cart", headers={"Authorization": f"Bearer {sent}"})
    assert r.status_code == 503
    refused = [e for e in await events(redis) if e.status == 503]
    assert len(refused) == 1
    assert refused[0].decision == "block"
    assert "CHECK_FAILED" in refused[0].reasons
    assert refused[0].request_id == r.json()["request_id"]


async def test_refusal_event_holds_no_token(gw, redis, token):
    await seed(redis)
    await redis.delete(keys.routes())
    sent = token()
    await gw.get("/cart", headers={"Authorization": f"Bearer {sent}"})
    dumped = json.dumps([fields for _, fields in await redis.xrange(keys.EVENTS)])
    assert sent not in dumped
    assert "Bearer" not in dumped


async def test_empty_redis_refusal_is_recorded_without_company(gw, redis, token):
    # Nothing is stored, so the event cannot name a company; it must still be written with the 503.
    r = await gw.get("/cart", headers={"Authorization": f"Bearer {token()}"})
    assert r.status_code == 503
    recorded = await events(redis)
    assert any(e.status == 503 and "CHECK_FAILED" in e.reasons for e in recorded)
