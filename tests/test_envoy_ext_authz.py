"""Envoy ext_authz adapter (integrations/envoy_ext_authz.py): Envoy allows a request only on 200. In process with fakeredis."""
import json
from types import SimpleNamespace

import pytest

from common import keys
from common.rules import ObjectRef, Rule
from gateway import pipeline
from integrations.envoy_ext_authz import create_app

PRODUCTS = Rule(operation="GET /products", method="GET", path="/products", public=True,
                sensitivity="public_read", approved=True)
CART = Rule(operation="GET /cart", method="GET", path="/cart", roles=["customer"], approved=True)
ORDER = Rule(operation="GET /orders/{order_id}", method="GET", path="/orders/{order_id}", roles=["customer"],
             object_refs=[ObjectRef(type="order", location="path", name="order_id")], approved=True)
ORDER_LIST = Rule(operation="GET /orders", method="GET", path="/orders", roles=["customer"],
                  object_refs=[ObjectRef(type="order", location="response", name="items[].id")], approved=True)


@pytest.fixture
async def adapter(redis, keypair, publish, monkeypatch):
    monkeypatch.setenv("HORKOS_CHECK_TIMEOUT_MS", "2000")
    await publish([PRODUCTS, CART, ORDER, ORDER_LIST], company="acme", mode="block")
    await redis.hset(keys.owner("order", "o-1"), mapping={"company": "acme", "owner": "u-acme-c1"})
    return create_app(redis=redis, public_key=keypair[1], hmac_key=b"ext-authz-test-hmac")


async def check(app, path, *, method="GET", headers=(), body=b""):
    """One HTTP check as Envoy sends it (no body unless the test sends one); returns (status, body bytes)."""
    sent, pending = [], [{"type": "http.request", "body": body, "more_body": False}]

    async def receive():
        return pending.pop(0) if pending else {"type": "http.disconnect"}

    async def send(message):
        sent.append(message)

    scope = {"type": "http", "method": method, "path": path, "raw_path": path.encode(), "query_string": b"",
             "headers": [(k.encode(), v.encode()) for k, v in headers], "client": ("203.0.113.9", 4000),
             "server": ("testserver", 80), "scheme": "http", "http_version": "1.1", "root_path": "", "app": None}
    await app(scope, receive, send)
    status = next(m["status"] for m in sent if m["type"] == "http.response.start")
    data = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    return status, data


def auth(token, **kw):
    return [("authorization", f"Bearer {token(**kw)}")]


async def last_event(redis):
    entries = await redis.xrange(keys.EVENTS)
    return json.loads(entries[-1][1]["e"])


async def test_public_route_allowed_with_empty_200(adapter):
    status, data = await check(adapter, "/products")
    assert status == 200
    assert data == b""


async def test_protected_route_without_token_denied(adapter):
    status, data = await check(adapter, "/cart")
    assert status == 401
    assert b"Traceback" not in data


async def test_bad_path_refused(adapter):
    status, _ = await check(adapter, "/products/../cart")
    assert status == 400


async def test_oversize_body_refused(adapter):
    status, _ = await check(adapter, "/products", body=b"x" * (64 * 1024 + 1))
    assert status == 413


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
async def test_body_methods_refused_before_gateway(adapter, redis, token, method):
    status, data = await check(adapter, "/cart", method=method, headers=auth(token, role="customer"))
    assert status == 403
    assert json.loads(data)["error"]
    event = await last_event(redis)
    assert event["status"] == 403 and event["decision"] == "block" and event["mode"] == "block"


async def test_body_methods_refused_even_for_public_route(adapter, redis):
    status, _ = await check(adapter, "/products", method="POST")
    assert status == 403


async def test_get_with_content_length_refused(adapter):
    status, _ = await check(adapter, "/products", headers=[("content-length", "5")])
    assert status == 403


async def test_get_with_transfer_encoding_refused(adapter):
    status, _ = await check(adapter, "/products", headers=[("transfer-encoding", "chunked")])
    assert status == 403


async def test_owner_allowed_other_user_and_other_company_denied(adapter, token, publish):
    await publish([ORDER], company="globex", mode="block")
    status, data = await check(adapter, "/orders/o-1", headers=auth(token, user="u-acme-c1"))
    assert status == 200 and data == b""
    status, _ = await check(adapter, "/orders/o-1", headers=auth(token, user="u-acme-c2"))
    assert status == 403
    status, _ = await check(adapter, "/orders/o-1", headers=auth(token, user="u-globex-c1", company="globex"))
    assert status == 403


async def test_response_object_ref_refused_even_for_owner(adapter, token):
    status, _ = await check(adapter, "/orders", headers=auth(token, user="u-acme-c1"))
    assert status == 403


async def test_forged_identity_and_tenant_headers_ignored(adapter, token):
    forged = [("x-horkos-user", "u-acme-c1"), ("x-horkos-company", "acme"), ("x-tenant-id", "acme"),
              ("x-company", "acme"), ("x-user-id", "u-acme-c1"), ("x-forwarded-for", "198.51.100.1")]
    status, _ = await check(adapter, "/orders/o-1", headers=forged + auth(token, user="u-acme-c2"))
    assert status == 403
    status, _ = await check(adapter, "/cart", headers=forged)
    assert status == 401


async def test_check_raise_gives_503(adapter, token, monkeypatch):
    async def boom(ctx):
        raise RuntimeError("check broke")
    monkeypatch.setattr(pipeline, "PIPELINE", [SimpleNamespace(check=boom)])
    status, data = await check(adapter, "/cart", headers=auth(token, role="customer"))
    assert status == 503
    assert json.loads(data)["error"] == "unavailable"


async def test_check_timeout_gives_503(adapter, token, monkeypatch):
    import asyncio

    async def hang(ctx):
        await asyncio.sleep(10)
    monkeypatch.setenv("HORKOS_CHECK_TIMEOUT_MS", "50")
    monkeypatch.setattr(pipeline, "PIPELINE", [SimpleNamespace(check=hang)])
    status, _ = await check(adapter, "/cart", headers=auth(token, role="customer"))
    assert status == 503
