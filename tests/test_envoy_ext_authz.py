"""Envoy ext_authz adapter (integrations/envoy_ext_authz.py): Envoy allows a request only on 200. In process with fakeredis."""
import pytest

from common.rules import Rule
from integrations.envoy_ext_authz import create_app

PRODUCTS = Rule(operation="GET /products", method="GET", path="/products", public=True,
                sensitivity="public_read", approved=True)
CART = Rule(operation="GET /cart", method="GET", path="/cart", roles=["customer"], approved=True)


@pytest.fixture
async def adapter(redis, keypair, publish, monkeypatch):
    monkeypatch.setenv("HORKOS_CHECK_TIMEOUT_MS", "2000")
    await publish([PRODUCTS, CART], company="acme", mode="block")
    return create_app(redis=redis, public_key=keypair[1], hmac_key=b"ext-authz-test-hmac")


async def check(app, path, *, headers=(), body=b""):
    """One HTTP check as Envoy sends it (no body unless the test sends one); returns (status, body bytes)."""
    sent, pending = [], [{"type": "http.request", "body": body, "more_body": False}]

    async def receive():
        return pending.pop(0) if pending else {"type": "http.disconnect"}

    async def send(message):
        sent.append(message)

    scope = {"type": "http", "method": "GET", "path": path, "raw_path": path.encode(), "query_string": b"",
             "headers": [(k.encode(), v.encode()) for k, v in headers], "client": ("203.0.113.9", 4000),
             "server": ("testserver", 80), "scheme": "http", "http_version": "1.1", "root_path": "", "app": None}
    await app(scope, receive, send)
    status = next(m["status"] for m in sent if m["type"] == "http.response.start")
    data = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    return status, data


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
