"""Release blockers at the gateway and backend boundary: spoofing, path tricks, unsigned calls, cross-company,
Redis down, a check that raises, script text in a path, the admin session and the published ports."""
import json
import re
import time
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from common import init_secrets, keys, signing
from common.rules import ObjectRef, Rule
from demo_api.app import create_app as demo_app
from gateway import checks as gateway_checks
from gateway.app import create_app as gateway_app
from gateway.checks import risk
from admin import mfa

REPO = Path(__file__).resolve().parents[2]
PRODUCTS = Rule(operation="GET /products", method="GET", path="/products", public=True,
                sensitivity="public_read", approved=True)
ORDER = Rule(operation="GET /orders/{order_id}", method="GET", path="/orders/{order_id}", roles=["customer", "admin"],
             object_refs=[ObjectRef(type="order", location="path", name="order_id")], approved=True)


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


# --- fail closed (Redis down is in test_blockers.py) -----------------------------------------------------------------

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
def dashboard(monkeypatch, tmp_path, redis):
    """Admin app with freshly generated dashboard users. Returns (client, {username: password})."""
    init_secrets.main(tmp_path)
    monkeypatch.setenv("HORKOS_SECRETS_DIR", str(tmp_path / "admin"))
    monkeypatch.setenv("HORKOS_DB", str(tmp_path / "horkos.db"))
    monkeypatch.setattr("redis.asyncio.from_url", lambda *args, **kwargs: redis)
    from admin.app import create_app as admin_app
    users = json.loads((tmp_path / "client" / "dashboard_users.json").read_text(encoding="utf-8"))
    # https: the session cookie is Secure, so a plain http client would never send it back.
    client = TestClient(admin_app(), base_url="https://testserver")
    client.secrets_dir = tmp_path / "admin"
    return client, {u["username"]: u["password"] for u in users}


def _login(dashboard, username: str):
    client, passwords = dashboard
    response = client.post("/admin/v1/auth/login", json={"username": username, "password": passwords[username]})
    assert response.status_code == 202, f"dashboard login returned {response.status_code}"
    assert client.get("/admin/v1/summary").status_code == 401  # password alone opens nothing
    codes = json.loads((client.secrets_dir / "dashboard_setup_codes.json").read_text(encoding="utf-8"))
    response = client.post("/admin/v1/auth/password",
                           json={"new_password": "a-new-test-password", "setup_code": codes[username]})
    assert response.status_code == 200, f"first password change returned {response.status_code}"
    secret = client.post("/admin/v1/auth/mfa/enroll").json()["secret"]
    code = mfa._code(secret, int(time.time()) // mfa.STEP)
    response = client.post("/admin/v1/auth/mfa/enroll/confirm", json={"code": code})
    assert response.status_code == 200, f"dashboard login returned {response.status_code}"
    return client, response.json()["csrf_token"]


UNBLOCK = "/admin/v1/users/u-acme-c1/unblock"    # an admin-only write (contracts section 11)
REASON = {"reason": "security test"}


def test_admin_write_without_session_is_401(dashboard):
    assert dashboard[0].post(UNBLOCK, json=REASON).status_code == 401


def test_admin_read_without_session_is_401(dashboard):
    assert dashboard[0].get("/admin/v1/summary").status_code == 401


def test_viewer_write_is_403(dashboard):
    client, csrf = _login(dashboard, "acme-viewer")
    assert client.post(UNBLOCK, json=REASON, headers={"X-CSRF-Token": csrf}).status_code == 403


def test_admin_write_needs_the_csrf_token(dashboard):
    client, csrf = _login(dashboard, "acme-admin")
    assert client.post(UNBLOCK, json=REASON).status_code == 403
    # Control: with the token the same call gets past authorisation (404 here, the user has no events yet).
    assert client.post(UNBLOCK, json=REASON, headers={"X-CSRF-Token": csrf}).status_code not in (401, 403, 501)


def test_wrong_mfa_code_does_not_open_the_dashboard(dashboard):
    client, passwords = dashboard
    assert client.post("/admin/v1/auth/login", json={"username": "acme-admin",
                                                     "password": passwords["acme-admin"]}).status_code == 202
    codes = json.loads((client.secrets_dir / "dashboard_setup_codes.json").read_text(encoding="utf-8"))
    assert client.post("/admin/v1/auth/password", json={"new_password": "a-new-test-password",
                                                        "setup_code": codes["acme-admin"]}).status_code == 200
    secret = client.post("/admin/v1/auth/mfa/enroll").json()["secret"]
    wrong = "000000" if mfa._code(secret, int(time.time()) // mfa.STEP) != "000000" else "111111"
    assert client.post("/admin/v1/auth/mfa/enroll/confirm", json={"code": wrong}).status_code == 401
    assert client.get("/admin/v1/summary").status_code == 401
