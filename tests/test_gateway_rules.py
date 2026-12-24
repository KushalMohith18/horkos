"""Company rule merge (docs/contracts.md section 10): a company row may only narrow what the route table allows.

In process with fakeredis; no Docker.
"""
import json

import httpx
import pytest

from common import keys
from common.rules import Creates, ObjectRef, Rule
from gateway.app import create_app as gateway_app

ORDER_REF = ObjectRef(type="order", location="path", name="order_id")
ORDER_ROUTE = Rule(operation="GET /orders/{order_id}", method="GET", path="/orders/{order_id}",
                   roles=["customer", "admin"], object_refs=[ORDER_REF], approved=True,
                   rate_limit_per_min=120)
PRODUCTS_ROUTE = Rule(operation="GET /products", method="GET", path="/products", public=True,
                      sensitivity="sensitive", approved=True)
COUPON_ROUTE = Rule(operation="POST /coupons/apply", method="POST", path="/coupons/apply", roles=["customer"],
                    flow="coupon", sensitivity="sensitive", approved=True)


def company_row(route: Rule, **changes) -> Rule:
    return route.model_copy(update=changes)


async def publish_company(redis, publish, route: Rule, row: Rule | None, mode: str = "block"):
    await publish([route], company="acme", mode=mode)
    if row is None:
        await redis.delete(keys.rules("acme"))
    else:
        await redis.set(keys.rules("acme"), json.dumps([row.model_dump()]))


async def own(redis, order_id, owner="u-acme-c1", company="acme"):
    await redis.hset(keys.owner("order", order_id), mapping={"company": company, "owner": owner})


async def decisions(redis):
    entries = [json.loads(f["e"]) for _, f in await redis.xrange(keys.EVENTS)]
    return [e for e in entries if e["kind"] == "decision"]


def auth(token, **extra):
    return {"Authorization": f"Bearer {token(**extra)}"}


# Object ownership cannot be switched off by a company row.

async def test_company_row_without_refs_still_refuses_another_companys_order(client, publish, redis, token):
    await publish_company(redis, publish, ORDER_ROUTE, company_row(ORDER_ROUTE, object_refs=[], creates=None))
    await own(redis, "ord-9001", owner="u-globex-c1", company="globex")
    response = await client.get("/orders/ord-9001", headers=auth(token))
    assert response.status_code == 403
    assert (await decisions(redis))[-1]["decision"] == "block"


async def test_company_row_without_refs_still_refuses_another_users_order(client, publish, redis, token):
    await publish_company(redis, publish, ORDER_ROUTE, company_row(ORDER_ROUTE, object_refs=[], creates=None))
    await own(redis, "ord-9002", owner="u-acme-c2")
    response = await client.get("/orders/ord-9002", headers=auth(token))
    assert response.status_code == 403


# A company row cannot make an operation public, change its flow, lower its sensitivity or raise its rate limit.

async def test_company_row_cannot_make_operation_public(client, publish, redis, token):
    await publish_company(redis, publish, ORDER_ROUTE, company_row(ORDER_ROUTE, public=True))
    response = await client.get("/orders/ord-9003")
    assert response.status_code == 401


@pytest.fixture
async def coupon_gw(redis, keypair, monkeypatch):
    """Gateway in front of a backend that accepts every write."""
    monkeypatch.setenv("HORKOS_CHECK_TIMEOUT_MS", "2000")
    backend = lambda request: httpx.Response(200, json={"id": "o-1", "order_id": "o-1", "total": 90, "discount": 10})
    upstream = httpx.AsyncClient(transport=httpx.MockTransport(backend), base_url="http://demo_api")
    app = gateway_app(redis=redis, upstream=upstream, public_key=keypair[1], hmac_key=b"k" * 32)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as c:
        yield c
    await upstream.aclose()


async def test_company_row_cannot_remove_coupon_flow(coupon_gw, publish, redis, token):
    await publish_company(redis, publish, COUPON_ROUTE, company_row(COUPON_ROUTE, flow=None))
    body = {"order_id": "o-1", "code": "WELCOME10"}
    first = await coupon_gw.post("/coupons/apply", json=body, headers=auth(token))
    assert first.status_code == 200
    second = await coupon_gw.post("/coupons/apply", json=body, headers=auth(token))
    assert second.status_code == 403


async def test_company_row_cannot_lower_sensitivity(client, publish, redis, token, monkeypatch):
    await publish_company(redis, publish, PRODUCTS_ROUTE,
                          company_row(PRODUCTS_ROUTE, sensitivity="public_read"))

    async def down(*args, **kwargs):
        raise ConnectionError("event store down")

    monkeypatch.setattr(redis, "xadd", down)           # a sensitive operation must fail closed
    response = await client.get("/products")
    assert response.status_code == 503


async def test_company_row_cannot_raise_rate_limit_above_route_ceiling(client, publish, redis, token):
    route = company_row(ORDER_ROUTE, rate_limit_per_min=2)
    await publish_company(redis, publish, route, company_row(route, rate_limit_per_min=1000))
    await own(redis, "ord-1001")
    statuses = [(await client.get("/orders/ord-1001", headers=auth(token))).status_code for _ in range(3)]
    assert statuses == [200, 200, 429]


# An unapproved or missing company row is unknown for non-public operations.

@pytest.mark.parametrize("row", [None, "unapproved"], ids=["missing", "unapproved"])
async def test_unknown_company_row_is_refused_in_block_mode(client, publish, redis, token, row):
    company = None if row is None else company_row(ORDER_ROUTE, approved=False)
    await publish_company(redis, publish, ORDER_ROUTE, company, mode="block")
    await own(redis, "ord-9005")
    response = await client.get("/orders/ord-9005", headers=auth(token))
    assert response.status_code == 403


@pytest.mark.parametrize("row", [None, "unapproved"], ids=["missing", "unapproved"])
async def test_unknown_company_row_is_would_block_in_alert_mode(client, publish, redis, token, row):
    company = None if row is None else company_row(ORDER_ROUTE, approved=False)
    await publish_company(redis, publish, ORDER_ROUTE, company, mode="alert")
    await own(redis, "ord-1001")
    response = await client.get("/orders/ord-1001", headers=auth(token))
    assert response.status_code == 200
    assert (await decisions(redis))[-1]["decision"] == "would_block"


async def test_unknown_company_row_still_checks_ownership_in_alert_mode(client, publish, redis, token):
    await publish_company(redis, publish, ORDER_ROUTE, None, mode="alert")
    await own(redis, "ord-9001", owner="u-globex-c1", company="globex")
    await client.get("/orders/ord-9001", headers=auth(token))
    decision = (await decisions(redis))[-1]
    assert decision["decision"] == "would_block"
    assert decision["operation"] == ORDER_ROUTE.operation
    assert {"UNKNOWN_ROUTE", "OTHER_COMPANY"} <= set(decision["reasons"])


ORDER_CREATE = Rule(operation="POST /orders", method="POST", path="/orders", roles=["customer"],
                    creates=Creates(type="order"), approved=True)


@pytest.mark.parametrize("row,mode", [(company_row(ORDER_CREATE, creates=None), "block"), (None, "alert")],
                         ids=["creates-null", "no-row"])
async def test_owner_is_recorded_whatever_the_company_row_says(coupon_gw, publish, redis, token, row, mode):
    await publish_company(redis, publish, ORDER_CREATE, row, mode=mode)
    response = await coupon_gw.post("/orders", json={}, headers=auth(token))
    assert response.status_code == 200
    assert await redis.hgetall(keys.owner("order", "o-1")) == {"company": "acme", "owner": "u-acme-c1"}
