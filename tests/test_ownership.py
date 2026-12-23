"""Object ownership: path, query and body refs, company and admin rules, create then read, enumeration, leaks."""
import asyncio
import json

import pytest

from common import keys
from common.reasons import Reason
from common.rules import Creates, ObjectRef, Rule
from gateway.checks import ownership
from gateway import pipeline
from gateway.context import Claims, Ctx, Upstream

ORDER_REF = ObjectRef(type="order", location="path", name="order_id")


def rule(method, path, refs=(), roles=("customer",), **extra):
    return Rule(operation=f"{method} {path}", method=method, path=path, roles=list(roles),
                object_refs=list(refs), approved=True, **extra)


GET_ORDER = rule("GET", "/orders/{order_id}", [ORDER_REF])


def auth(token):
    return {"Authorization": f"Bearer {token}"}


async def own(redis, order_id, owner="u-acme-c1", company="acme"):
    await redis.hset(keys.owner("order", order_id), mapping={"company": company, "owner": owner})


async def decisions(redis):
    entries = [json.loads(f["e"]) for _, f in await redis.xrange(keys.EVENTS)]
    return [e for e in entries if e["kind"] == "decision"]


def claims(user="u-acme-c1", company="acme", role="customer"):
    return Claims(sub=user, company=company, role=role, sid="s", jti="j", exp=0)


def make_ctx(redis, the_rule, the_claims=None, mode="block"):
    return Ctx(request_id="r", method="GET", path="/", query={}, headers={}, body=b"", json=None,
               client_ip="", redis=redis, rule=the_rule, claims=the_claims, mode=mode)


async def test_own_object_is_forwarded(client, publish, redis, token):
    await publish([GET_ORDER], company="acme", mode="block")
    await own(redis, "ord-1001")
    response = await client.get("/orders/ord-1001", headers=auth(token()))
    assert response.status_code == 200
    assert (await decisions(redis))[-1]["decision"] == "allow"


@pytest.mark.parametrize("method", ["GET", "PATCH", "DELETE"])
async def test_another_users_object_by_path_is_refused(client, publish, redis, token, method):
    await publish([rule(method, "/orders/{order_id}", [ORDER_REF])], company="acme", mode="block")
    await own(redis, "ord-1001", owner="u-acme-c2")
    response = await client.request(method, "/orders/ord-1001", headers=auth(token()))
    assert response.status_code == 403
    assert (await decisions(redis))[-1]["reasons"] == ["NOT_OWNER"]


async def test_other_company_object_is_refused(client, publish, redis, token):
    await publish([GET_ORDER], company="acme", mode="block")
    await own(redis, "ord-1001", owner="u-globex-c1", company="globex")
    response = await client.get("/orders/ord-1001", headers=auth(token()))
    assert response.status_code == 403
    assert (await decisions(redis))[-1]["reasons"] == ["OTHER_COMPANY"]


async def test_unknown_owner_is_refused(client, publish, redis, token):
    await publish([GET_ORDER], company="acme", mode="block")
    response = await client.get("/orders/ord-1001", headers=auth(token()))
    assert response.status_code == 403
    assert (await decisions(redis))[-1]["reasons"] == ["UNKNOWN_OWNER"]


async def test_admin_flag_allows_same_company_object_only(client, publish, redis, token):
    admin_rule = rule("GET", "/orders/{order_id}", [ORDER_REF], roles=("customer", "admin"),
                      admin_any_object=True)
    await publish([admin_rule], company="acme", mode="block")
    await own(redis, "ord-1001", owner="u-acme-c1")
    await client.get("/orders/ord-1001", headers=auth(token(user="u-acme-a1", role="admin")))
    assert (await decisions(redis))[-1]["decision"] == "allow"

    await own(redis, "ord-1002", owner="u-globex-c1", company="globex")
    await client.get("/orders/ord-1002", headers=auth(token(user="u-acme-a1", role="admin")))
    assert (await decisions(redis))[-1]["reasons"] == ["OTHER_COMPANY"]


async def test_admin_without_flag_is_refused_for_customer_object(client, publish, redis, token):
    admin_rule = rule("GET", "/orders/{order_id}", [ORDER_REF], roles=("customer", "admin"))
    await publish([admin_rule], company="acme", mode="block")
    await own(redis, "ord-1001", owner="u-acme-c1")
    response = await client.get("/orders/ord-1001", headers=auth(token(user="u-acme-a1", role="admin")))
    assert response.status_code == 403
    assert (await decisions(redis))[-1]["reasons"] == ["NOT_OWNER"]


async def test_query_and_body_refs_are_checked(client, publish, redis, token):
    search = rule("GET", "/search", [ObjectRef(type="order", location="query", name="order_id")])
    checkout = rule("POST", "/checkout", [ObjectRef(type="order", location="body", name="order_id")])
    await publish([search, checkout], company="acme", mode="block")
    await own(redis, "ord-1001", owner="u-acme-c2")
    assert (await client.get("/search?order_id=ord-1001", headers=auth(token()))).status_code == 403
    assert (await client.post("/checkout", json={"order_id": "ord-1001"}, headers=auth(token()))).status_code == 403
    assert (await decisions(redis))[-1]["reasons"] == ["NOT_OWNER"]


async def test_non_string_body_id_is_refused(client, publish, token):
    checkout = rule("POST", "/checkout", [ObjectRef(type="order", location="body", name="order_id")])
    await publish([checkout], company="acme", mode="block")
    response = await client.post("/checkout", json={"order_id": 5}, headers=auth(token()))
    assert response.status_code == 403


async def test_created_object_is_owned_by_its_creator(client, publish, token):
    create = rule("POST", "/orders", creates=Creates(type="order"))
    await publish([create, GET_ORDER], company="acme", mode="block")
    made = await client.post("/orders", json={"items": [{"product_id": "p-1", "qty": 1}]}, headers=auth(token()))
    assert made.status_code == 201
    order_id = made.json()["id"]
    assert (await client.get(f"/orders/{order_id}", headers=auth(token()))).status_code == 200
    assert (await client.get(f"/orders/{order_id}", headers=auth(token(user="u-acme-c2")))).status_code == 403


async def test_create_never_overwrites_an_existing_owner(redis):
    create = rule("POST", "/orders", creates=Creates(type="order"))
    await own(redis, "ord-9001", owner="u-acme-c2")
    ctx = make_ctx(redis, create, claims(user="u-acme-c1"))
    await ownership.after(ctx, Upstream("response", 201, {"id": "ord-9001"}))
    assert await redis.hget(keys.owner("order", "ord-9001"), "owner") == "u-acme-c2"


async def test_failed_create_records_no_owner(redis):
    create = rule("POST", "/orders", creates=Creates(type="order"))
    ctx = make_ctx(redis, create, claims())
    await ownership.after(ctx, Upstream("response", 500, {"id": "ord-9002"}))
    assert await redis.exists(keys.owner("order", "ord-9002")) == 0


async def test_foreign_id_in_response_withholds_it(redis):
    listing = rule("GET", "/orders", [ObjectRef(type="order", location="response", name="items[].id")])
    await own(redis, "ord-1001")
    await own(redis, "ord-2001", owner="u-acme-c2")
    ctx = make_ctx(redis, listing, claims())
    leak = await ownership.after(ctx, Upstream("response", 200, {"items": [{"id": "ord-1001"}, {"id": "ord-2001"}]}))
    assert leak.action == "block" and leak.reasons == [Reason.RESPONSE_LEAK]
    assert await ownership.after(ctx, Upstream("response", 200, {"items": [{"id": "ord-1001"}]})) is None


async def test_null_response_id_is_not_a_leak(redis):
    export = rule("GET", "/orders/{order_id}/export",
                  [ObjectRef(type="invoice", location="response", name="invoice_id")])
    ctx = make_ctx(redis, export, claims())
    assert await ownership.after(ctx, Upstream("response", 200, {"order": {}, "invoice_id": None})) is None


async def test_fifty_guessed_ids_end_the_session_and_record_enumeration(client, publish, redis, token):
    await publish([GET_ORDER], company="acme", mode="block")
    headers = auth(token())
    statuses = [(await client.get(f"/orders/ord-{3000 + n}", headers=headers)).status_code for n in range(50)]
    assert statuses == [403] * 3 + [401] * 47
    events = await decisions(redis)
    assert events[1]["reasons"] == ["UNKNOWN_OWNER"]
    assert events[2]["reasons"] == ["UNKNOWN_OWNER", "ID_ENUMERATION"] and events[2]["decision"] == "revoke"


async def test_alert_mode_counts_misses_under_shadow_keys(client, publish, redis, token):
    await publish([GET_ORDER], company="acme", mode="alert")
    await client.get("/orders/ord-3001", headers=auth(token()))
    assert (await decisions(redis))[-1]["decision"] == "would_block"
    assert await redis.scard(keys.shadow(keys.object_miss("acme", "u-acme-c1"))) == 1
    assert await redis.exists(keys.object_miss("acme", "u-acme-c1")) == 0


async def test_slow_response_check_withholds_the_response(redis, monkeypatch):
    listing = rule("GET", "/orders", [ObjectRef(type="order", location="response", name="items[].id")])

    async def slow(ctx, pairs):
        await asyncio.sleep(1)
    monkeypatch.setattr(ownership, "_owners", slow)
    ctx = make_ctx(redis, listing, claims())
    up = Upstream("response", 200, {"items": [{"id": "ord-1001"}]})
    leak = await pipeline.run_after(ctx, [ownership], up, 0.05)
    assert leak is not None and leak.reasons == [Reason.RESPONSE_LEAK]
    assert ctx.decision == "block" and ctx.severity == "low"


@pytest.mark.parametrize("body", [None, {"items": [{}]}, {"items": [{"id": "bad id"}]}])
async def test_unverifiable_response_is_withheld_without_blaming_the_user(redis, body):
    listing = rule("GET", "/orders", [ObjectRef(type="order", location="response", name="items[].id")])
    ctx = make_ctx(redis, listing, claims())
    leak = await pipeline.run_after(ctx, [ownership], Upstream("response", 200, body), 0.05)
    assert leak is not None and leak.reasons == [Reason.RESPONSE_LEAK]
    assert ctx.decision == "block" and ctx.severity == "low"


@pytest.fixture
def flawed_routes(monkeypatch):
    monkeypatch.setenv("DEMO_TEST_ENDPOINTS", "1")     # must be set before the client builds the backend


@pytest.mark.parametrize("user,company,reason", [("u-acme-c2", "acme", "NOT_OWNER"),
                                                 ("u-globex-c1", "globex", "OTHER_COMPANY")])
async def test_flawed_routes_are_protected_and_data_is_unchanged(flawed_routes, client, publish, redis, token,
                                                                  user, company, reason):
    rules = [rule(m, "/test/flawed/orders/{order_id}", [ORDER_REF]) for m in ("GET", "PATCH", "DELETE")]
    for name in ("acme", "globex"):
        await publish(rules, company=name, mode="block")
    await own(redis, "ord-1001")
    path = "/test/flawed/orders/ord-1001"
    before = await client.get(path, headers=auth(token()))
    assert before.status_code == 200
    attacker = auth(token(user=user, company=company))
    change = {"items": [{"product_id": "p-2", "qty": 9}]}
    for method, body in [("GET", None), ("PATCH", change), ("DELETE", None)]:
        response = await client.request(method, path, json=body, headers=attacker)
        assert response.status_code == 403
        assert (await decisions(redis))[-1]["reasons"][0] == reason
    after = await client.get(path, headers=auth(token()))
    assert after.status_code == 200 and after.json() == before.json()


async def test_other_company_query_and_body_refs_are_refused(client, publish, redis, token):
    search = rule("GET", "/search", [ObjectRef(type="order", location="query", name="order_id")])
    checkout = rule("POST", "/checkout", [ObjectRef(type="order", location="body", name="order_id")])
    await publish([search, checkout], company="globex", mode="block")
    await own(redis, "ord-1001")
    attacker = auth(token(user="u-globex-c1", company="globex"))
    for method, url, body in [("GET", "/search?order_id=ord-1001", None),
                              ("POST", "/checkout", {"order_id": "ord-1001"})]:
        assert (await client.request(method, url, json=body, headers=attacker)).status_code == 403
        assert (await decisions(redis))[-1]["reasons"] == ["OTHER_COMPANY"]
