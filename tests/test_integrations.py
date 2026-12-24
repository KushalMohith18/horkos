"""ASGI middleware (integrations/asgi.py): the gateway's verdicts in front of a wrapped app, in process with fakeredis.

Requests are sent as raw ASGI scopes so paths reach the middleware exactly as the server would pass them.
"""
import json

import pytest
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from common import keys
from common.events import Event
from common.rules import Rule
from integrations.asgi import Gate

PRODUCTS = Rule(operation="GET /products", method="GET", path="/products", public=True,
                sensitivity="public_read", approved=True)
CART = Rule(operation="GET /cart", method="GET", path="/cart", roles=["customer"], approved=True)
BOOM = Rule(operation="GET /boom", method="GET", path="/boom", public=True, sensitivity="public_read", approved=True)
LOGIN = Rule(operation="POST /auth/login", method="POST", path="/auth/login", public=True, flow="login",
             sensitivity="sensitive", approved=True)
RULES = [PRODUCTS, CART, BOOM, LOGIN]


@pytest.fixture
async def gate(redis, keypair, publish, monkeypatch):
    monkeypatch.setenv("HORKOS_CHECK_TIMEOUT_MS", "2000")
    await publish(RULES, company="acme", mode="block")
    app = FastAPI()
    app.state.hits = []

    @app.get("/products")
    async def products(request: Request):
        app.state.hits.append(request.url.path)
        return {"items": []}

    @app.get("/cart")
    async def cart(request: Request):
        app.state.hits.append(request.url.path)
        return {"items": []}

    @app.get("/boom")
    async def boom():
        raise RuntimeError("app failed")

    @app.post("/auth/login")
    async def login(request: Request):
        app.state.hits.append(request.url.path)
        return JSONResponse({"error": "wrong password"}, status_code=401)

    return Gate(app, redis=redis, public_key=keypair[1], hmac_key=b"integrations-test-hmac"), app


async def call(gate, path, *, method="GET", query=b"", headers=(), body=b"", client=("203.0.113.9", 4000)):
    """Sends one HTTP request as an ASGI scope; returns (status, body bytes, response headers)."""
    sent, pending = [], [{"type": "http.request", "body": body, "more_body": False}]

    async def receive():
        return pending.pop(0) if pending else {"type": "http.disconnect"}

    async def send(message):
        sent.append(message)

    scope = {"type": "http", "method": method, "path": path, "raw_path": path.encode(), "query_string": query,
             "headers": [(k.lower().encode(), v.encode()) for k, v in headers], "client": client}
    await gate(scope, receive, send)
    start = sent[0]
    return start["status"], b"".join(m.get("body", b"") for m in sent[1:]), start["headers"]


def bearer(token):
    return ("authorization", f"Bearer {token}")


async def events(redis):
    return [Event.model_validate_json(f["e"]) for _, f in await redis.xrange(keys.EVENTS)]


async def test_allowed_request_reaches_app_and_gets_its_response(gate, redis):
    gw, app = gate
    status, body, _ = await call(gw, "/products", query=b"page=2")
    assert status == 200
    assert json.loads(body) == {"items": []}
    assert app.state.hits == ["/products"]


async def test_missing_token_on_protected_route_is_refused_and_not_forwarded(gate, redis):
    gw, app = gate
    status, _, _ = await call(gw, "/cart")
    assert status == 401
    assert app.state.hits == []


async def test_app_failure_gives_upstream_500_with_no_details(gate, redis):
    gw, _ = gate
    status, body, _ = await call(gw, "/boom")
    assert status == 500
    assert b"app failed" not in body and b"Traceback" not in body and b"RuntimeError" not in body


async def test_duplicate_header_is_refused_with_400_and_recorded(gate, redis):
    gw, app = gate
    status, _, _ = await call(gw, "/products", headers=[("x-role", "customer"), ("x-role", "admin")])
    assert status == 400
    assert app.state.hits == []
    refused = [e for e in await events(redis) if e.status == 400]
    assert len(refused) == 1 and refused[0].decision == "block" and refused[0].reasons == ["BAD_REQUEST"]


@pytest.mark.parametrize("path", ["/orders/2/../../products", "/products/./x", "//x/products", "/../products"])
async def test_paths_the_app_could_route_differently_are_refused(gate, redis, path):
    gw, app = gate
    status, _, _ = await call(gw, path)
    assert status == 400
    assert app.state.hits == []


async def test_hash_in_query_is_refused_with_400(gate, redis):
    gw, app = gate
    status, _, _ = await call(gw, "/products", query=b"page=1#&role=admin")
    assert status == 400
    assert app.state.hits == []


async def test_websocket_is_closed_with_1008(gate, redis):
    gw, app = gate
    sent = []

    async def receive():
        return {"type": "websocket.connect"}

    async def send(message):
        sent.append(message)

    await gw({"type": "websocket", "path": "/products", "headers": []}, receive, send)
    assert sent == [{"type": "websocket.close", "code": 1008}]
    assert app.state.hits == []


async def test_body_over_cap_is_refused_with_413_and_recorded(gate, redis):
    gw, app = gate
    body = b'{"x":"' + b"a" * (64 * 1024) + b'"}'
    status, _, _ = await call(gw, "/auth/login", method="POST", body=body,
                              headers=[("content-type", "application/json")])
    assert status == 413
    assert app.state.hits == []
    assert any(e.status == 413 and e.reasons == ["BAD_REQUEST"] for e in await events(redis))


async def test_repeated_wrong_passwords_reach_429_because_the_app_status_is_seen(gate, redis):
    # The after-check must see the app's 401, or the reservations are given back and the lockout never counts.
    gw, app = gate
    body = json.dumps({"email": "owner@acme.test", "password": "wrong"}).encode()
    statuses = []
    for _ in range(6):
        status, _, _ = await call(gw, "/auth/login", method="POST", body=body,
                                  headers=[("content-type", "application/json")])
        statuses.append(status)
    assert statuses == [401] * 5 + [429]
    assert len(app.state.hits) == 5
    # Locked by the wrong-password count, not by the code-request limit (which a faked 2xx would reach).
    locked = [e for e in await events(redis) if e.status == 429]
    assert len(locked) == 1 and locked[0].reasons == ["OTP_LOCKED"]
