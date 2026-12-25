"""Company rule merge (docs/contracts.md section 10): a company row may only narrow what the route table allows.

In process with fakeredis; no Docker.
"""
import json

import httpx
import pytest

from admin.store import Store
from admin.trainer import _fit
from common import keys
from common.reasons import Reason
from common.rules import COMPANY_FIELDS, Creates, ObjectRef, Rule
from gateway import model as seqmodel
from gateway import pipeline
from gateway.app import create_app as gateway_app
from gateway.checks import role
from gateway.context import Claims, Ctx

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
    # None: the table is published but has no row. A deleted table is a different case (503, test_gateway_failclosed).
    await redis.set(keys.rules("acme"), json.dumps([] if row is None else [row.model_dump()]))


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
    assert {"RULE_NOT_APPROVED", "OTHER_COMPANY"} <= set(decision["reasons"])
    assert "UNKNOWN_ROUTE" not in decision["reasons"]


ORDER_CREATE = Rule(operation="POST /orders", method="POST", path="/orders", roles=["customer"],
                    creates=Creates(type="order"), approved=True)


@pytest.mark.parametrize("row,mode", [(company_row(ORDER_CREATE, creates=None), "block"), (None, "alert")],
                         ids=["creates-null", "no-row"])
async def test_owner_is_recorded_whatever_the_company_row_says(coupon_gw, publish, redis, token, row, mode):
    await publish_company(redis, publish, ORDER_CREATE, row, mode=mode)
    response = await coupon_gw.post("/orders", json={}, headers=auth(token))
    assert response.status_code == 200
    assert await redis.hgetall(keys.owner("order", "o-1")) == {"company": "acme", "owner": "u-acme-c1"}


# The reason says what is wrong, and only the company-editable fields ever leave the company row.

async def test_company_row_with_another_operation_name_is_refused(client, publish, redis, token):
    await publish_company(redis, publish, ORDER_ROUTE, company_row(ORDER_ROUTE, operation="GET /orders/{id}"))
    await own(redis, "ord-1001")
    response = await client.get("/orders/ord-1001", headers=auth(token))
    assert response.status_code == 403
    assert (await decisions(redis))[-1]["reasons"] == ["RULE_NOT_APPROVED"]


@pytest.mark.parametrize("flow", ["login", "otp", "otp_resend", "coupon", "checkout", "payment_webhook", "confirm"])
async def test_company_row_changes_only_company_fields(client, publish, redis, token, monkeypatch, flow):
    route = company_row(ORDER_ROUTE, flow=flow, sensitivity="sensitive", creates=Creates(type="invoice"),
                        prev_step="GET /orders")
    row = company_row(route, flow=None, sensitivity="public_read", object_refs=[], creates=None, prev_step=None,
                      public=True, roles=["admin"], admin_any_object=True, rate_limit_per_min=5)
    await publish_company(redis, publish, route, row)
    seen = []

    async def capture(ctx, timeout, modules):
        seen.append(ctx.rule)
        return [], None

    monkeypatch.setattr(pipeline, "run_checks", capture)
    await client.get("/orders/ord-1001", headers=auth(token))
    assert seen == [route.model_copy(update={name: getattr(row, name) for name in COMPANY_FIELDS})]


async def test_company_row_widens_roles_for_its_own_company_only(client, publish, redis, token):
    route = company_row(ORDER_ROUTE, roles=["admin"])
    await publish([route], company="globex", mode="block")
    await publish_company(redis, publish, route, company_row(route, roles=["admin", "customer"]))
    await own(redis, "ord-1001")
    await own(redis, "ord-1005", owner="u-globex-c1", company="globex")
    assert (await client.get("/orders/ord-1001", headers=auth(token))).status_code == 200
    other = auth(token, sub="u-globex-c1", company="globex")
    assert (await client.get("/orders/ord-1005", headers=other)).status_code == 403


async def test_role_check_refuses_an_unapproved_rule():
    claims = Claims(sub="u-acme-c1", company="acme", role="customer", sid="s", jti="j", exp=2**31)
    ctx = Ctx(request_id="r", method="GET", path="/orders/o", query={}, headers={}, body=b"", json=None,
              client_ip="", redis=None, claims=claims, rule=company_row(ORDER_ROUTE, approved=False))
    assert (await role.check(ctx)).reasons == [Reason.RULE_NOT_APPROVED]


@pytest.mark.parametrize("owner,trains", [("u-acme-c1", True), ("u-acme-c2", False)], ids=["own", "not-owner"])
async def test_order_model_learns_from_clean_calls_to_unapproved_operations(client, publish, redis, token,
                                                                             owner, trains, pg):
    await publish_company(redis, publish, ORDER_ROUTE, None, mode="alert")
    await own(redis, "ord-1001", owner=owner)
    await client.get("/orders/ord-1001", headers=auth(token))
    recorded = (await decisions(redis))[-1]
    assert recorded["decision"] == "would_block"
    store = Store(**pg.dsns())
    store.ingest([json.dumps({**recorded, "id": f"e{i}", "session_ref": f"s{i}"})
                  for i in range(seqmodel.MIN_SESSIONS)], "1-0")
    rows = store.session_events("acme")
    if trains:
        assert _fit(rows, {})[1]["customer"]
    else:
        with pytest.raises(ValueError):
            _fit(rows, {})
