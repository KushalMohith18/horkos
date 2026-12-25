"""#60 follow-ups for the ASGI middleware (integrations/asgi.py), in process with fakeredis.

Covers: cross-user and cross-company ownership through Gate, app exception gives the upstream 500 with no detail
leaked and only the exception type logged, a mid-stream app raise is never a truncated 200, refusal events respect
the gateway backlog cap, and a ':' in a path is judged as the app routes it.
"""
import json

import httpx
import pytest
from fastapi import FastAPI, Request
from fastapi.responses import StreamingResponse

from common import keys
from common.events import Event
from common.rules import ObjectRef, Rule
from gateway.app import MAX_BACKLOG, create_app
from integrations.asgi import Gate

ORDER_REF = ObjectRef(type="order", location="path", name="order_id")
GET_ORDER = Rule(operation="GET /orders/{order_id}", method="GET", path="/orders/{order_id}", roles=["customer"],
                 object_refs=[ORDER_REF], approved=True)
REPORT = Rule(operation="GET /reports:export", method="GET", path="/reports:export", public=True,
              sensitivity="public_read", approved=True)
BOOM = Rule(operation="GET /boom", method="GET", path="/boom", public=True, sensitivity="public_read", approved=True)
STREAM = Rule(operation="GET /stream", method="GET", path="/stream", public=True, sensitivity="public_read", approved=True)
RULES = [GET_ORDER, REPORT, BOOM, STREAM]


@pytest.fixture
async def gate(redis, keypair, publish, monkeypatch):
    monkeypatch.setenv("HORKOS_CHECK_TIMEOUT_MS", "2000")
    await publish(RULES, company="acme", mode="block")
    app = FastAPI()
    app.state.hits = []

    @app.get("/orders/{order_id}")
    async def order(order_id: str, request: Request):
        app.state.hits.append(request.url.path)
        return {"id": order_id}

    @app.get("/reports:export")
    async def report(request: Request):
        app.state.hits.append(request.url.path)
        return {"ok": True}

    @app.get("/boom")
    async def boom():
        raise RuntimeError("app failed")

    @app.get("/stream")
    async def stream():
        async def chunks():
            yield b"partial-"
            raise RuntimeError("stream failed")
        return StreamingResponse(chunks(), media_type="text/plain")

    return Gate(app, redis=redis, public_key=keypair[1], hmac_key=b"integrations-followups-hmac"), app


async def call(gate, path, *, token=None, query=b""):
    """Sends one HTTP GET as an ASGI scope; returns (status, body bytes)."""
    sent, pending = [], [{"type": "http.request", "body": b"", "more_body": False}]

    async def receive():
        return pending.pop(0) if pending else {"type": "http.disconnect"}

    async def send(message):
        sent.append(message)

    headers = [(b"authorization", f"Bearer {token}".encode())] if token else []
    scope = {"type": "http", "method": "GET", "path": path, "raw_path": path.encode(), "query_string": query,
             "headers": headers, "client": ("203.0.113.9", 4000)}
    await gate(scope, receive, send)
    return sent[0]["status"], b"".join(m.get("body", b"") for m in sent[1:])


async def own(redis, order_id, owner, company="acme"):
    await redis.hset(keys.owner("order", order_id), mapping={"company": company, "owner": owner})


async def events(redis):
    return [Event.model_validate_json(f["e"]) for _, f in await redis.xrange(keys.EVENTS)]


async def test_owner_reaches_own_order_through_gate(gate, redis, token):
    gw, app = gate
    await own(redis, "ord-1001", owner="u-acme-c1")
    status, body = await call(gw, "/orders/ord-1001", token=token())
    assert status == 200
    assert json.loads(body) == {"id": "ord-1001"}
    assert app.state.hits == ["/orders/ord-1001"]


async def test_other_customer_in_same_company_is_refused_and_not_forwarded(gate, redis, token):
    gw, app = gate
    await own(redis, "ord-1001", owner="u-acme-c1")
    status, _ = await call(gw, "/orders/ord-1001", token=token(user="u-acme-c2"))
    assert status == 403
    assert app.state.hits == []


async def test_customer_of_other_company_is_refused_and_not_forwarded(gate, redis, token, publish):
    # Rules are published for globex too, so the refusal comes from the ownership check, not a missing ruleset.
    gw, app = gate
    await publish(RULES, company="globex", mode="block")
    await own(redis, "ord-1001", owner="u-acme-c1")
    status, _ = await call(gw, "/orders/ord-1001", token=token(user="u-globex-c1", company="globex"))
    assert status == 403  # the gateway's verdict for another company's object (test_ownership.py)
    assert app.state.hits == []


async def test_verdicts_match_the_plain_gateway_on_ownership_cases(gate, redis, token, publish, keypair):
    # Same verdict as a plain gateway (no middleware) on the same request: own object, other user, other company, unknown owner.
    gw, _ = gate
    await publish(RULES, company="globex", mode="block")
    await own(redis, "ord-1001", owner="u-acme-c1")
    order_app = FastAPI()

    @order_app.get("/orders/{order_id}")
    async def order(order_id: str):
        return {"id": order_id}

    plain = create_app(redis=redis, public_key=keypair[1], hmac_key=b"integrations-followups-hmac",
                       upstream=httpx.AsyncClient(transport=httpx.ASGITransport(app=order_app), base_url="http://up"))
    cases = [("ord-1001", token()), ("ord-1001", token(user="u-acme-c2")),
             ("ord-1001", token(user="u-globex-c1", company="globex")), ("ord-404", token())]
    for order_id, tok in cases:
        mine, _ = await call(gw, f"/orders/{order_id}", token=tok)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=plain), base_url="http://gw") as c:
            theirs = await c.get(f"/orders/{order_id}", headers={"authorization": f"Bearer {tok}"})
        assert mine == theirs.status_code, (order_id, mine, theirs.status_code)


async def test_app_exception_gives_upstream_500_with_no_detail_and_records_a_decision_event(gate, redis):
    gw, _ = gate
    status, body = await call(gw, "/boom")
    assert status == 500
    assert b"app failed" not in body and b"Traceback" not in body and b"RuntimeError" not in body
    recorded = [e for e in await events(redis) if e.status == 500]
    assert len(recorded) == 1 and recorded[0].decision == "allow"   # forwarded by the gateway, then the outcome (contract section 13)


async def test_app_exception_logs_exception_type_only(gate, redis, caplog):
    gw, _ = gate
    with caplog.at_level("ERROR", logger="horkos.integrations"):
        await call(gw, "/boom")
    assert "RuntimeError" in caplog.text
    assert "app failed" not in caplog.text


async def test_mid_stream_app_raise_is_never_a_truncated_200(gate, redis):
    gw, _ = gate
    status, body = await call(gw, "/stream")
    assert status in (500, 503)
    assert b"partial-" not in body and b"stream failed" not in body


async def test_refusal_event_is_not_stored_when_backlog_is_full(gate, redis):
    gw, app = gate
    # Fill the event stream to the gateway's cap, then send an unauthenticated bad request.
    filler = json.dumps({"kind": "decision"})
    for _ in range(MAX_BACKLOG):
        await redis.xadd(keys.EVENTS, {"e": filler})
    before = await redis.xlen(keys.EVENTS)
    sent, pending = [], [{"type": "http.request", "body": b"", "more_body": False}]

    async def receive():
        return pending.pop(0) if pending else {"type": "http.disconnect"}

    async def send(message):
        sent.append(message)

    scope = {"type": "http", "method": "GET", "path": "/products", "raw_path": b"/products", "query_string": b"",
             "headers": [(b"x-role", b"customer"), (b"x-role", b"admin")], "client": ("203.0.113.9", 4000)}
    await gw(scope, receive, send)
    assert sent[0]["status"] == 400
    assert app.state.hits == []
    assert await redis.xlen(keys.EVENTS) == before


async def test_colon_in_path_is_judged_as_the_app_routes_it(gate, redis, token):
    # A public rule on "/reports:export" must allow the request the app receives, not a re-encoded one.
    gw, app = gate
    status, body = await call(gw, "/reports:export")
    assert status == 200
    assert json.loads(body) == {"ok": True}
    assert app.state.hits == ["/reports:export"]


async def test_forged_signature_is_401_and_not_forwarded(gate, redis, token):
    from common.init_secrets import _keypair
    gw, app = gate
    await own(redis, "ord-1001", owner="u-acme-c1")
    forged = token(key=_keypair()[0])  # signed by a key the gateway does not trust
    status, _ = await call(gw, "/orders/ord-1001", token=forged)
    assert status == 401
    assert app.state.hits == []


async def test_identity_header_cannot_replace_the_verified_token(gate, redis, token):
    # The client's token is u-acme-c2; a header claiming to be u-acme-c1 (the owner) must not change who is checked.
    gw, app = gate
    await own(redis, "ord-1001", owner="u-acme-c1")
    sent, pending = [], [{"type": "http.request", "body": b"", "more_body": False}]

    async def receive():
        return pending.pop(0) if pending else {"type": "http.disconnect"}

    async def send(message):
        sent.append(message)

    scope = {"type": "http", "method": "GET", "path": "/orders/ord-1001", "raw_path": b"/orders/ord-1001",
             "query_string": b"", "client": ("203.0.113.9", 4000),
             "headers": [(b"authorization", f"Bearer {token(user='u-acme-c2')}".encode()),
                         (b"x-user-id", b"u-acme-c1"), (b"x-role", b"admin"), (b"x-company", b"acme")]}
    await gw(scope, receive, send)
    assert sent[0]["status"] == 403  # judged as u-acme-c2, who does not own the order
    assert app.state.hits == []
