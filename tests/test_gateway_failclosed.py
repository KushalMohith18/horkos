"""Fail closed when Redis is empty or partly restored (issue #28, decision D23).

A signed-in request to a protected route must get 503 and never reach the backend when the mode,
the route table or the company's rules are missing. Public reads are not affected.

In process with fakeredis and a counting fake upstream; no Docker.
"""
import json

import httpx
import pytest

from common import keys
from common.rules import Rule
from gateway import rebuild
from gateway.app import create_app

HMAC = b"failclosed-test-hmac"
CART = Rule(operation="GET /cart", method="GET", path="/cart", roles=["customer"], approved=True)
PRODUCTS = Rule(operation="GET /products", method="GET", path="/products", public=True,
                sensitivity="public_read", approved=True)
ROUTES = [CART, PRODUCTS]


@pytest.fixture
def hits():
    return []


@pytest.fixture
async def gw(redis, keypair, hits, monkeypatch):
    monkeypatch.setenv("HORKOS_CHECK_TIMEOUT_MS", "2000")

    def backend(request: httpx.Request) -> httpx.Response:
        hits.append(request.url.path)
        return httpx.Response(200, json={"ok": True})

    upstream = httpx.AsyncClient(transport=httpx.MockTransport(backend), base_url="http://demo_api")
    app = create_app(redis=redis, upstream=upstream, public_key=keypair[1], hmac_key=HMAC)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as c:
        yield c
    await upstream.aclose()


async def seed(redis, companies=("acme",), mode="block"):
    """Full state: route table, and for each company its rules and settings."""
    data = json.dumps([r.model_dump() for r in ROUTES])
    await redis.set(keys.routes(), data)
    await redis.incr(keys.routes_version())
    for company in companies:
        await redis.set(keys.rules(company), data)
        await redis.hset(keys.settings(company), mapping={"mode": mode})
        await redis.hincrby(keys.settings(company), "config_version", 1)
        await redis.set(rebuild.ready_key(company), await rebuild.run_id(redis))   # the durable-state rebuild marker (#32)


def auth(token, **extra):
    return {"Authorization": f"Bearer {token(**extra)}"}


async def test_full_state_serves_signed_in_request(gw, redis, token, hits):
    await seed(redis)
    r = await gw.get("/cart", headers=auth(token))
    assert r.status_code == 200
    assert hits == ["/cart"]


@pytest.mark.parametrize("path", ["/cart", "/some/unlisted/path"])
async def test_empty_redis_refuses_signed_in_request_without_reaching_backend(gw, token, hits, path):
    r = await gw.get(path, headers=auth(token))
    assert r.status_code == 503
    assert hits == []


@pytest.mark.parametrize("mode", ["alert", "block"])
async def test_missing_route_table_refuses_in_every_mode(gw, redis, token, hits, mode):
    await seed(redis, mode=mode)
    await redis.delete(keys.routes())
    r = await gw.get("/cart", headers=auth(token))
    assert r.status_code == 503
    assert hits == []


async def test_missing_settings_refuses_only_that_company(gw, redis, token, hits):
    await seed(redis, companies=("acme", "globex"))
    await redis.delete(keys.settings("acme"))
    r = await gw.get("/cart", headers=auth(token))
    assert r.status_code == 503
    assert hits == []

    served = await gw.get("/cart", headers=auth(token, user="u-globex-c1", company="globex"))
    assert served.status_code == 200
    assert hits == ["/cart"]


async def test_missing_rules_refuses_only_that_company(gw, redis, token, hits):
    await seed(redis, companies=("acme", "globex"))
    await redis.delete(keys.rules("acme"))

    refused = await gw.get("/cart", headers=auth(token))
    assert refused.status_code == 503
    assert hits == []

    served = await gw.get("/cart", headers=auth(token, user="u-globex-c1", company="globex"))
    assert served.status_code == 200
    assert hits == ["/cart"]


async def test_public_read_unaffected_when_settings_missing(gw, redis, hits):
    await seed(redis)
    await redis.delete(keys.settings("acme"))
    r = await gw.get("/products")
    assert r.status_code == 200
    assert hits == ["/products"]


@pytest.mark.parametrize("lost", ["routes", "rules"])
async def test_table_deleted_after_it_was_cached_refuses(gw, redis, token, hits, lost):
    await seed(redis)
    assert (await gw.get("/cart", headers=auth(token))).status_code == 200
    await redis.delete(keys.routes() if lost == "routes" else keys.rules("acme"))
    r = await gw.get("/cart", headers=auth(token))
    assert r.status_code == 503
    assert hits == ["/cart"]


async def test_settings_deleted_then_restored_serves_again(gw, redis, token, hits):
    # Compose check sequence from #28: serve, delete the settings key (503), restore it (served again).
    await seed(redis)
    assert (await gw.get("/cart", headers=auth(token))).status_code == 200
    saved = await redis.hgetall(keys.settings("acme"))
    await redis.delete(keys.settings("acme"))
    assert (await gw.get("/cart", headers=auth(token))).status_code == 503
    await redis.hset(keys.settings("acme"), mapping=saved)
    assert (await gw.get("/cart", headers=auth(token))).status_code == 200
    assert hits == ["/cart", "/cart"]


async def test_cross_user_order_read_refused_when_settings_missing(gw, redis, token, hits):
    # Reported on main f51fd81: deleting the settings key let a customer read another customer's order (200).
    order = Rule(operation="GET /orders/{order_id}", method="GET", path="/orders/{order_id}", roles=["customer"],
                 approved=True, object_refs=[{"type": "order", "location": "path", "name": "order_id"}])
    table = json.dumps([r.model_dump() for r in [CART, PRODUCTS, order]])
    await redis.set(keys.routes(), table)
    await redis.set(keys.rules("acme"), table)                      # settings key never written
    r = await gw.get("/orders/o-globex-7", headers=auth(token))
    assert r.status_code == 503
    assert hits == []


@pytest.mark.parametrize("saved", [{"mode": "off", "config_version": "1"}, {"config_version": "1"}],
                         ids=["invalid", "absent"])
async def test_settings_without_a_valid_mode_refuses(gw, redis, token, hits, saved):
    await seed(redis)
    await redis.delete(keys.settings("acme"))
    await redis.hset(keys.settings("acme"), mapping=saved)
    r = await gw.get("/cart", headers=auth(token))
    assert r.status_code == 503
    assert hits == []


@pytest.mark.parametrize("changed", ["routes", "rules"])
async def test_restored_table_with_a_reused_version_is_not_served_from_cache(gw, redis, token, hits, changed):
    await seed(redis)
    assert (await gw.get("/cart", headers=auth(token))).status_code == 200
    stricter = json.dumps([CART.model_copy(update={"roles": ["admin"]} if changed == "rules"
                                           else {"path": "/basket"}).model_dump()])
    await redis.set(keys.routes() if changed == "routes" else keys.rules("acme"), stricter)   # same version
    r = await gw.get("/cart", headers=auth(token))
    assert r.status_code == 403
    assert hits == ["/cart"]


@pytest.mark.parametrize("lost, message", [
    ("routes", "route table missing or unreadable: LookupError"),
    ("settings", "mode missing or invalid for company acme"),
    ("rules", "rules missing for company acme"),
])
async def test_refusal_logs_which_data_is_missing(gw, redis, token, caplog, lost, message):
    await seed(redis)
    await redis.delete({"routes": keys.routes(), "settings": keys.settings("acme"), "rules": keys.rules("acme")}[lost])
    sent = token()
    assert (await gw.get("/cart", headers={"Authorization": f"Bearer {sent}"})).status_code == 503
    assert message in caplog.messages
    assert sent not in caplog.text


@pytest.mark.parametrize("lost", ["settings", "rules", "rules_unreadable", "settings_unreadable"])
async def test_login_does_not_reveal_which_accounts_exist_when_company_data_is_missing(gw, redis, hits, lost):
    await seed(redis)
    login = Rule(operation="POST /auth/login", method="POST", path="/auth/login", public=True, flow="login",
                 approved=True)
    await redis.set(keys.routes(), json.dumps([login.model_dump()]))
    await redis.hset(keys.account("known@acme.test"), "company", "acme")
    if lost == "rules_unreadable":
        await redis.set(keys.rules("acme"), "{not json")
    elif lost == "settings_unreadable":             # wrong Redis type: hgetall raises
        await redis.set(keys.settings("acme"), "not a hash")
    else:
        await redis.delete(keys.settings("acme") if lost == "settings" else keys.rules("acme"))

    known, unknown = [await gw.post("/auth/login", json={"email": email, "password": "test-only"})
                      for email in ("known@acme.test", "nobody@acme.test")]

    assert known.status_code == unknown.status_code == 200
    assert hits == ["/auth/login", "/auth/login"]
