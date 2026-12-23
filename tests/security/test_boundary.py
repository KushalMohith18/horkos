"""Release blockers at the gateway and backend boundary: spoofing, path tricks, unsigned calls, cross-company,
Redis down, a check that raises, script text in a path, the admin session and the published ports."""
import json
import re
import time
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from common import keys, signing
from common.rules import ObjectRef, Rule
from demo_api.app import create_app as demo_app
from gateway import checks as gateway_checks
from gateway.app import create_app as gateway_app
from gateway.checks import risk

REPO = Path(__file__).resolve().parents[2]
PRODUCTS = Rule(operation="GET /products", method="GET", path="/products", public=True,
                sensitivity="public_read", approved=True)
ORDER = Rule(operation="GET /orders/{order_id}", method="GET", path="/orders/{order_id}", roles=["customer", "admin"],
             object_refs=[ObjectRef(type="order", location="path", name="order_id")], approved=True)
INVOICE = Rule(operation="GET /invoices/{invoice_id}", method="GET", path="/invoices/{invoice_id}",
               roles=["customer", "admin"], object_refs=[ObjectRef(type="invoice", location="path", name="invoice_id")],
               approved=True)
ACCOUNT = Rule(operation="GET /accounts/{account_id}", method="GET", path="/accounts/{account_id}",
               roles=["customer", "admin"], object_refs=[ObjectRef(type="account", location="path", name="account_id")],
               approved=True)
PROFILE = Rule(operation="GET /users/{user_id}/profile", method="GET", path="/users/{user_id}/profile",
               roles=["customer", "admin"], object_refs=[ObjectRef(type="user", location="path", name="user_id")],
               approved=True)

# Seed (docs/contracts.md section 3): globex c1 owns these; acme c1 must never see them.
GLOBEX_OBJECTS = [
    ("order", "/orders/ord-1005", ORDER, "ord-1005"),
    ("invoice", "/invoices/inv-2005", INVOICE, "inv-2005"),
    ("account", "/accounts/acc-3003", ACCOUNT, "acc-3003"),
    ("user", "/users/u-globex-c1/profile", PROFILE, "u-globex-c1"),
]


def _events_text(redis_items) -> str:
    return "\n".join(f["e"] for _, f in redis_items)


# --- spoofed headers -------------------------------------------------------------------------------------------

async def test_client_supplied_gateway_and_tenant_headers_never_reach_backend(upstream_log, publish):
    client, seen = upstream_log
    await publish([PRODUCTS])
    response = await client.get("/products", headers={
        "x-horkos-signature": "forged", "x-horkos-timestamp": str(int(time.time())),
        "x-tenant-id": "globex", "x-company": "globex", "x-user-id": "u-globex-c1",
        "x-forwarded-for": "10.9.9.9", "x-real-ip": "10.9.9.9"})
    assert response.status_code == 200 and len(seen) == 1
    sent = seen[0].headers
    assert sent["x-horkos-signature"] != "forged"
    for header in ("x-tenant-id", "x-company", "x-user-id", "x-forwarded-for", "x-real-ip"):
        assert header not in sent


async def test_company_header_cannot_override_token_company(client, publish, token, redis):
    await publish([ORDER], company="acme", mode="alert")
    await client.get("/orders/ord-1001", headers={
        "Authorization": f"Bearer {token(company='acme')}", "X-Company": "globex", "X-Tenant-Id": "globex"})
    decisions = [json.loads(f["e"]) for _, f in await redis.xrange(keys.EVENTS)]
    assert decisions and all(d["company"] == "acme" for d in decisions)


# --- path tricks -----------------------------------------------------------------------------------------------

@pytest.mark.parametrize("path", [
    "/products/%2e%2e/orders/ord-1001", "/products/..%2forders", "/products%2fp-1", "/products/%2e%2e%2fadmin",
    "/products/%5c..%5cadmin", "/products;..;/orders", "/products/p-1%00", "/products/./p-1",
    "/products/%252e%252e/admin", "/PRODUCTS", "/products/%2e/p-1",
])
async def test_path_tricks_are_refused_before_backend(upstream_log, publish, path):
    client, seen = upstream_log
    await publish([PRODUCTS])
    response = await client.get(path)
    assert response.status_code == 403 and seen == []


# --- backend accepts only gateway-signed calls -------------------------------------------------------------------

@pytest.fixture
def backend(keypair, hmac_key, monkeypatch):
    monkeypatch.setenv("DEMO_TEST_ENDPOINTS", "1")
    return TestClient(demo_app(public_key=keypair[1], hmac_key=hmac_key))


@pytest.mark.parametrize("method,path", [("GET", "/orders"), ("POST", "/orders"), ("GET", "/admin/users"),
                                         ("GET", "/me"), ("GET", "/orders/ord-1001")])
def test_backend_refuses_direct_call_without_signature(backend, token, method, path):
    response = backend.request(method, path, headers={"Authorization": f"Bearer {token()}"})
    assert response.status_code == 401


def test_backend_refuses_signature_made_with_another_key(backend, token):
    ts = str(int(time.time()))
    auth = f"Bearer {token()}"
    sig = signing.gateway_signature(b"not-the-gateway-key", ts, "GET", "/orders", "", auth, b"")
    response = backend.get("/orders", headers={"Authorization": auth, signing.TS_HEADER: ts, signing.SIG_HEADER: sig})
    assert response.status_code == 401


def test_backend_refuses_stale_signature(backend, token, hmac_key):
    ts = str(int(time.time()) - 120)
    auth = f"Bearer {token()}"
    sig = signing.gateway_signature(hmac_key, ts, "GET", "/orders", "", auth, b"")
    response = backend.get("/orders", headers={"Authorization": auth, signing.TS_HEADER: ts, signing.SIG_HEADER: sig})
    assert response.status_code == 401


def test_demo_api_has_no_published_port():
    text = (REPO / "docker-compose.yml").read_text(encoding="utf-8")
    anchors = text.split("services:", 1)[0]
    block = re.search(r"^  demo_api:\n(.*?)(?=^  [a-z_]+:\n|\Z)", text, re.S | re.M)
    assert block is not None
    assert "ports" not in block.group(1) and "ports" not in anchors


# --- cross-company on every object type ----------------------------------------------------------------------------

@pytest.mark.parametrize("kind,path,rule,object_id", GLOBEX_OBJECTS, ids=[g[0] for g in GLOBEX_OBJECTS])
async def test_cross_company_object_is_refused_and_not_returned(client, publish, token, kind, path, rule, object_id):
    await publish([rule], company="acme", mode="block")
    response = await client.get(path, headers={"Authorization": f"Bearer {token(user='u-acme-c1')}"})
    assert response.status_code in (403, 404)
    assert object_id not in response.text and "globex" not in response.text


# --- fail closed --------------------------------------------------------------------------------------------------

class BrokenRedis:
    """Every call fails the way a dropped connection does."""

    def __getattr__(self, name):
        async def down(*args, **kwargs):
            raise ConnectionError("redis down")
        return down


async def test_redis_down_gives_503_for_logged_in_traffic(keypair, token, hmac_key, monkeypatch):
    monkeypatch.setenv("HORKOS_CHECK_TIMEOUT_MS", "2000")
    seen = []
    upstream = httpx.AsyncClient(transport=httpx.MockTransport(lambda r: seen.append(r) or httpx.Response(200)),
                                 base_url="http://demo_api")
    app = gateway_app(redis=BrokenRedis(), upstream=upstream, public_key=keypair[1], hmac_key=hmac_key)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as c:
        for path in ("/orders", "/orders/ord-1001", "/accounts/acc-3001"):
            response = await c.get(path, headers={"Authorization": f"Bearer {token()}"})
            assert response.status_code == 503, path
    assert seen == []


async def test_check_that_raises_gives_503_and_no_forward(upstream_log, publish, token, monkeypatch):
    client, seen = upstream_log

    async def boom(ctx):
        raise RuntimeError("check bug")

    monkeypatch.setattr(risk, "check", boom)
    await publish([ORDER], company="acme", mode="alert")
    response = await client.get("/orders/ord-1001", headers={"Authorization": f"Bearer {token()}"})
    assert response.status_code == 503 and seen == []


async def test_script_text_in_path_is_stored_as_unknown_operation(client, publish, redis):
    await publish([PRODUCTS])
    response = await client.get("/products/%3Cscript%3Ealert(1)%3C%2Fscript%3E")
    assert response.status_code == 403
    events = [json.loads(f["e"]) for _, f in await redis.xrange(keys.EVENTS)]
    assert events and all(e["operation"] == "UNKNOWN" for e in events)
    assert "script" not in _events_text(await redis.xrange(keys.EVENTS)).lower()


# --- admin API session rules (docs/contracts.md section 11) ----------------------------------------------------

@pytest.fixture
def admin(monkeypatch):
    from admin.app import create_app as admin_app
    return TestClient(admin_app())


def test_admin_write_without_session_is_401(admin):
    response = admin.put("/admin/v1/settings/mode", json={"mode": "block"})
    assert response.status_code == 401


def test_admin_read_without_session_is_401(admin):
    assert admin.get("/admin/v1/summary").status_code == 401


def test_viewer_write_is_403_and_missing_csrf_is_403(admin):
    login = admin.post("/admin/v1/auth/login", json={"username": "acme-viewer", "password": "x" * 16})
    assert login.status_code == 200, "login is not implemented yet (returns 501)"
    csrf = login.json()["csrf_token"]
    assert admin.put("/admin/v1/settings/mode", json={"mode": "block"},
                     headers={"X-CSRF-Token": csrf}).status_code == 403
    assert admin.put("/admin/v1/settings/mode", json={"mode": "alert"}).status_code == 403
