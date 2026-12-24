"""Explicit sharing grants at the gateway (D11): read allows GET, update adds PUT and PATCH.

DELETE, export and share operations are never granted. Expired, withdrawn or cross-company grants are refused.
"""
import json
import time

import httpx
import pytest

from common import keys, signing
from common.rules import ObjectRef, Rule
from gateway.app import create_app as gateway_app
from gateway.checks import ownership
from gateway.context import Upstream
from tests.conftest import HMAC_KEY
from tests.test_ownership import claims, make_ctx

ORDER_REF = ObjectRef(type="order", location="path", name="order_id")
OWNER = "u-acme-c1"
GRANTEE = "u-acme-c2"


def rule(method, path, refs=(), roles=("customer",)):
    return Rule(operation=f"{method} {path}", method=method, path=path, roles=list(roles),
                object_refs=list(refs), approved=True)


ROUTES = [
    rule("GET", "/orders/{order_id}", [ORDER_REF]),
    rule("PUT", "/orders/{order_id}", [ORDER_REF]),
    rule("PATCH", "/orders/{order_id}", [ORDER_REF]),
    rule("DELETE", "/orders/{order_id}", [ORDER_REF]),
    rule("PUT", "/orders/{order_id}/share", [ORDER_REF]),
    rule("PUT", "/orders/{order_id}/cancel", [ORDER_REF]),
    rule("GET", "/orders/{order_id}/export", [ORDER_REF]),
    rule("PUT", "/carts/{cart_id}", [ObjectRef(type="cart", location="path", name="cart_id"),
                                     ObjectRef(type="order", location="body", name="order_id")]),
    rule("GET", "/invoices/{invoice_id}", [ObjectRef(type="invoice", location="path", name="invoice_id"),
                                           ObjectRef(type="order", location="response", name="order_id")]),
]


def auth(token, user=GRANTEE, company="acme"):
    return {"Authorization": f"Bearer {token(user=user, company=company)}"}


async def own(redis, order_id="ord-1001", owner=OWNER, company="acme"):
    await redis.hset(keys.owner("order", order_id), mapping={"company": company, "owner": owner})


async def put_grant(redis, level="read", expires_at=None, company="acme", user=GRANTEE,
                    gid="g-1", order_id="ord-1001"):
    key = keys.grant(company, "order", order_id, user)
    expires_at = time.time() + 3600 if expires_at is None else expires_at
    await redis.hset(key, mapping={"company": company, "user": user, "level": level,
                                   "expires_at": str(expires_at), "grant_id": gid})
    await redis.expire(key, 3600)
    return key


@pytest.fixture
async def forwarded(redis, keypair, monkeypatch):
    """Gateway in front of a recording stub API: returns (client, requests the API received)."""
    monkeypatch.setenv("HORKOS_CHECK_TIMEOUT_MS", "2000")
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(200, json={"id": "ord-1001"})

    upstream = httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url="http://demo_api")
    app = gateway_app(redis=redis, upstream=upstream, public_key=keypair[1], hmac_key=HMAC_KEY)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as c:
        yield c, seen
    await upstream.aclose()


async def test_grant_statement_is_forwarded_and_covered_by_gateway_mac(forwarded, redis, token, shared):
    client, seen = forwarded
    await put_grant(redis, level="update", gid="g-9")
    assert (await client.get("/orders/ord-1001", headers=auth(token))).status_code == 200
    request = seen[-1]
    statement = request.headers[signing.GRANT_HEADER]
    data = json.loads(statement)
    assert float(data.pop("expires_at")) > time.time()
    assert data == {"grant_id": "g-9", "company": "acme", "user": GRANTEE, "type": "order",
                    "id": "ord-1001", "method": "GET", "level": "update"}
    args = (HMAC_KEY, request.headers[signing.SIG_HEADER], request.headers[signing.TS_HEADER], "GET",
            "/orders/ord-1001", "", request.headers["authorization"], b"")
    assert signing.verify_gateway(*args, statement)
    assert not signing.verify_gateway(*args, statement.replace("g-9", "g-x"))   # a changed statement is refused
    assert not signing.verify_gateway(*args)                                    # and so is dropping it


async def test_client_sent_grant_header_is_never_forwarded(forwarded, redis, token, shared):
    client, seen = forwarded
    forged = {**auth(token, user=OWNER), signing.GRANT_HEADER: '{"grant_id":"forged"}'}
    assert (await client.get("/orders/ord-1001", headers=forged)).status_code == 200
    assert signing.GRANT_HEADER not in seen[-1].headers


@pytest.mark.parametrize("method, path", [("DELETE", "/orders/ord-1001"), ("PUT", "/orders/ord-1001/share"),
                                          ("GET", "/orders/ord-1001/export")])
async def test_no_statement_forwarded_for_refused_operation(forwarded, redis, token, shared, method, path):
    client, seen = forwarded
    await put_grant(redis, level="update")
    assert (await client.request(method, path, headers=auth(token))).status_code == 403
    assert seen == []


async def decisions(redis):
    entries = [json.loads(f["e"]) for _, f in await redis.xrange(keys.EVENTS)]
    return [e for e in entries if e["kind"] == "decision"]


async def last_decision(redis):
    return (await decisions(redis))[-1]


@pytest.fixture
async def shared(publish, redis):
    await publish(ROUTES, company="acme", mode="block")
    await own(redis)


async def test_read_grant_allows_get(client, redis, token, shared):
    await put_grant(redis, level="read")
    response = await client.get("/orders/ord-1001", headers=auth(token))
    assert response.status_code != 403
    assert (await last_decision(redis))["decision"] == "allow"


@pytest.mark.parametrize("method", ["PUT", "PATCH", "DELETE"])
async def test_read_grant_refuses_writes(client, redis, token, shared, method):
    await put_grant(redis, level="read")
    response = await client.request(method, "/orders/ord-1001", headers=auth(token))
    assert response.status_code == 403
    assert (await last_decision(redis))["reasons"] == ["NOT_OWNER"]


@pytest.mark.parametrize("method", ["GET", "PUT", "PATCH"])
async def test_update_grant_allows_read_and_update(client, redis, token, shared, method):
    await put_grant(redis, level="update")
    response = await client.request(method, "/orders/ord-1001", headers=auth(token))
    assert response.status_code != 403
    assert (await last_decision(redis))["decision"] == "allow"


async def test_update_grant_refuses_delete(client, redis, token, shared):
    await put_grant(redis, level="update")
    response = await client.delete("/orders/ord-1001", headers=auth(token))
    assert response.status_code == 403
    assert (await last_decision(redis))["reasons"] == ["NOT_OWNER"]


async def test_update_grant_refuses_share_operation(client, redis, token, shared):
    await put_grant(redis, level="update")
    response = await client.put("/orders/ord-1001/share", headers=auth(token))
    assert response.status_code == 403
    assert (await last_decision(redis))["reasons"] == ["NOT_OWNER"]


async def test_expired_grant_is_refused_on_next_request(client, redis, token, shared):
    await put_grant(redis, level="read", expires_at=time.time() - 1)
    response = await client.get("/orders/ord-1001", headers=auth(token))
    assert response.status_code == 403
    assert (await last_decision(redis))["reasons"] == ["NOT_OWNER"]


async def test_withdrawn_grant_is_refused_on_next_request(client, redis, token, shared):
    key = await put_grant(redis, level="update")
    assert (await client.get("/orders/ord-1001", headers=auth(token))).status_code != 403
    await redis.delete(key)
    response = await client.get("/orders/ord-1001", headers=auth(token))
    assert response.status_code == 403
    assert (await last_decision(redis))["reasons"] == ["NOT_OWNER"]


async def test_grant_on_another_object_does_not_apply(client, redis, token, shared):
    await own(redis, "ord-1002")
    await put_grant(redis, level="update", order_id="ord-1001")
    response = await client.get("/orders/ord-1002", headers=auth(token))
    assert response.status_code == 403
    assert (await last_decision(redis))["reasons"] == ["NOT_OWNER"]


async def test_grant_for_another_user_does_not_apply(client, redis, token, shared):
    await put_grant(redis, level="update", user="u-acme-c3")
    response = await client.get("/orders/ord-1001", headers=auth(token))
    assert response.status_code == 403
    assert (await last_decision(redis))["reasons"] == ["NOT_OWNER"]


async def test_hand_written_grant_with_other_company_is_refused(client, redis, token, shared):
    # Written under the acme key but naming globex: the record's company must match the caller's.
    await put_grant(redis, level="update", company="globex")
    key = keys.grant("acme", "order", "ord-1001", GRANTEE)
    await redis.hset(key, mapping={"company": "globex", "user": GRANTEE, "level": "update",
                                   "expires_at": str(time.time() + 3600), "grant_id": "g-x"})
    response = await client.get("/orders/ord-1001", headers=auth(token))
    assert response.status_code == 403
    assert (await last_decision(redis))["reasons"] == ["NOT_OWNER"]


async def test_grant_never_crosses_companies(client, redis, token, publish):
    # The object belongs to globex. An acme grant written by hand must not open it.
    await publish(ROUTES, company="acme", mode="block")
    await own(redis, owner="u-globex-c1", company="globex")
    await put_grant(redis, level="update", company="acme")
    response = await client.get("/orders/ord-1001", headers=auth(token))
    assert response.status_code == 403
    assert (await last_decision(redis))["reasons"] == ["OTHER_COMPANY"]


async def test_grant_does_not_help_object_without_owner(client, redis, token, shared):
    await redis.delete(keys.owner("order", "ord-1001"))
    await put_grant(redis, level="update")
    response = await client.get("/orders/ord-1001", headers=auth(token))
    assert response.status_code == 403
    assert (await last_decision(redis))["reasons"] == ["UNKNOWN_OWNER"]


async def test_decision_records_grant_id(client, redis, token, shared):
    await put_grant(redis, level="read", gid="g-42")
    await client.get("/orders/ord-1001", headers=auth(token))
    assert (await last_decision(redis))["snapshot"]["grant_id"] == "g-42"


async def test_no_grant_id_without_grant(client, redis, token, shared):
    await client.get("/orders/ord-1001", headers=auth(token, user=OWNER))
    assert (await last_decision(redis))["snapshot"].get("grant_id") is None


async def test_update_grant_refuses_export(client, redis, token, shared):
    await put_grant(redis, level="update")
    response = await client.get("/orders/ord-1001/export", headers=auth(token))
    assert response.status_code == 403
    assert (await last_decision(redis))["reasons"] == ["NOT_OWNER"]


@pytest.mark.parametrize("expires_at", ["nan", "inf", "", "tomorrow"])
async def test_malformed_expiry_is_refused(client, redis, token, shared, expires_at):
    await put_grant(redis, expires_at=expires_at)
    response = await client.get("/orders/ord-1001", headers=auth(token))
    assert response.status_code == 403
    assert (await last_decision(redis))["reasons"] == ["NOT_OWNER"]


@pytest.mark.parametrize("order_granted", [False, True])
async def test_linked_record_in_response_needs_its_own_grant(redis, order_granted):
    await own(redis)
    await redis.hset(keys.owner("invoice", "inv-1"), mapping={"company": "acme", "owner": OWNER})
    invoice = keys.grant("acme", "invoice", "inv-1", GRANTEE)
    await redis.hset(invoice, mapping={"company": "acme", "user": GRANTEE, "level": "read",
                                       "expires_at": str(time.time() + 60), "grant_id": "g-inv"})
    if order_granted:
        await put_grant(redis, gid="g-ord")
    ctx = make_ctx(redis, ROUTES[-1], claims(user=GRANTEE))
    ctx.path_params = {"invoice_id": "inv-1"}
    assert (await ownership.check(ctx)).action == "allow"
    result = await ownership.after(ctx, Upstream("response", 200, {"order_id": "ord-1001"}))
    assert (result is None) is order_granted
    assert ctx.snapshot.grant_id == "g-inv"


@pytest.mark.parametrize("level", ["read", "update"])
async def test_grant_refuses_sub_route_of_record(client, redis, token, shared, level):
    await put_grant(redis, level=level)
    response = await client.put("/orders/ord-1001/cancel", headers=auth(token))
    assert response.status_code == 403
    assert (await last_decision(redis))["reasons"] == ["NOT_OWNER"]


async def test_grant_is_not_recorded_as_owner_match(client, redis, token, shared):
    await put_grant(redis, level="read", gid="g-7")
    await client.get("/orders/ord-1001", headers=auth(token))
    snapshot = (await last_decision(redis))["snapshot"]
    assert snapshot["owner_match"] is False
    assert snapshot["grant_id"] == "g-7"


async def test_owner_is_recorded_as_owner_match(client, redis, token, shared):
    await client.get("/orders/ord-1001", headers=auth(token, user=OWNER))
    assert (await last_decision(redis))["snapshot"]["owner_match"] is True


async def test_grant_refuses_record_named_on_another_records_route(client, redis, token, shared):
    await redis.hset(keys.owner("cart", "cart-1"), mapping={"company": "acme", "owner": GRANTEE})
    await put_grant(redis, level="update")
    response = await client.put("/carts/cart-1", json={"order_id": "ord-1001"}, headers=auth(token))
    assert response.status_code == 403
    assert (await last_decision(redis))["reasons"] == ["NOT_OWNER"]


async def test_grant_made_and_withdrawn_through_admin_api_is_honoured_then_refused(
        client, redis, token, shared, tmp_path):
    from admin.app import create_app
    from tests.test_shares import P, USERS, body, session

    admin_app = create_app(redis=redis, db_path=str(tmp_path / "e2e.db"), users=USERS)  # no on_startup: it republishes the demo rules
    await redis.hset(keys.account("grantee@acme.test"), mapping={"company": "acme", "user_id": GRANTEE})
    admin = await session(admin_app, "acme-admin", "acme", "admin")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=admin_app), base_url="https://admin.test") as ac:
        grant_id = (await ac.post(P, json=body(id="ord-1001", email="grantee@acme.test"), headers=admin)).json()["id"]
        assert (await client.get("/orders/ord-1001", headers=auth(token))).status_code != 403
        assert (await ac.delete(f"{P}/{grant_id}", headers=admin)).status_code == 204
    response = await client.get("/orders/ord-1001", headers=auth(token))
    assert response.status_code == 403
    assert (await last_decision(redis))["reasons"] == ["NOT_OWNER"]
