import json

import httpx

from common import keys
from common.rules import ObjectRef, Rule
from demo_api.app import create_app as demo_app

PRODUCTS = Rule(operation="GET /products", method="GET", path="/products", public=True,
                sensitivity="public_read", approved=True)
ORDER = Rule(operation="GET /orders/{order_id}", method="GET", path="/orders/{order_id}", roles=["customer"],
             object_refs=[ObjectRef(type="order", location="path", name="order_id")], approved=True)


async def events(redis):
    return [json.loads(f["e"]) for _, f in await redis.xrange(keys.EVENTS)]


async def test_public_read_is_signed_forwarded_and_recorded(client, publish, redis):
    await publish([PRODUCTS])
    response = await client.get("/products")
    assert response.status_code == 200 and response.json()["items"]
    assert [e["kind"] for e in await events(redis)] == ["decision", "outcome"]


async def test_backend_refuses_unsigned_requests(keypair):
    transport = httpx.ASGITransport(app=demo_app(public_key=keypair[1], hmac_key=b"k"))
    async with httpx.AsyncClient(transport=transport, base_url="http://demo_api") as direct:
        assert (await direct.get("/products")).status_code == 401


async def test_missing_and_forged_tokens_are_rejected_in_alert_mode(client, publish, token):
    await publish([ORDER], company="acme", mode="alert")
    from common.init_secrets import _keypair
    forged = token(key=_keypair()[0])
    assert (await client.get("/orders/ord-1001")).status_code == 401
    response = await client.get("/orders/ord-1001", headers={"Authorization": f"Bearer {forged}"})
    assert response.status_code == 401


async def test_unimplemented_check_fails_closed(client, publish, token, monkeypatch):
    from gateway.checks import sequence

    async def unfinished(ctx):
        raise NotImplementedError
    monkeypatch.setattr(sequence, "check", unfinished)
    await publish([ORDER], company="acme", mode="alert")
    response = await client.get("/orders/ord-1001", headers={"Authorization": f"Bearer {token()}"})
    assert response.status_code == 503


async def test_unknown_route_blocked_without_company(client, publish):
    await publish([PRODUCTS])
    assert (await client.get("/nope")).status_code == 403
    assert (await client.get("/products%2f..%2fadmin")).status_code == 403


async def test_unknown_route_is_only_flagged_for_a_company_in_alert_mode(client, publish, token, redis):
    await publish([PRODUCTS], company="acme", mode="alert")
    response = await client.get("/nope", headers={"Authorization": f"Bearer {token()}"})
    assert response.status_code == 404      # forwarded; the backend has no such route
    assert (await events(redis))[0]["decision"] == "would_block"
