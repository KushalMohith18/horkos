"""Durable state (issue #32, decisions D22 and D23): Redis loss must never serve protected requests unchecked,
and PostgreSQL decides coupon and payment claims.

In process with fakeredis, a counting fake upstream and an in-memory stand-in for the PostgreSQL calls that
gateway/rebuild.py makes (claims, revocations, locks, owners). No Docker, no live database. The fake keeps the
unique-key and final-state rules of the claims table in Python; the real constraints are proven only by the
live database tests (tests/test_db_live.py), which are not run here.
"""
import asyncio
import json
from pathlib import Path

import fakeredis
import httpx
import pytest

from common import keys
from common.events import session_ref
from common.rules import Creates, ObjectRef, Rule
from gateway import rebuild
from gateway.app import create_app

HMAC = b"durable-state-test-hmac"
CART = Rule(operation="GET /cart", method="GET", path="/cart", roles=["customer"], approved=True)
PRODUCTS = Rule(operation="GET /products", method="GET", path="/products", public=True,
                sensitivity="public_read", approved=True)
COUPON = Rule(operation="POST /coupons/apply", method="POST", path="/coupons/apply", roles=["customer"],
              flow="coupon", approved=True)
ORDER = Rule(operation="GET /orders/{order_id}", method="GET", path="/orders/{order_id}", roles=["customer"],
             object_refs=[ObjectRef(type="order", location="path", name="order_id")], approved=True)
CREATE = Rule(operation="POST /orders", method="POST", path="/orders", roles=["customer"],
              creates=Creates(type="order"), approved=True)
CONFIRM = Rule(operation="POST /orders/{order_id}/confirm", method="POST", path="/orders/{order_id}/confirm",
               roles=["customer"], flow="confirm", approved=True)
ROUTES = [CART, PRODUCTS, COUPON, ORDER, CREATE, CONFIRM]
ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def hits():
    return []


@pytest.fixture
async def gw(redis, keypair, hits, fake_pg, monkeypatch):
    monkeypatch.setenv("HORKOS_CHECK_TIMEOUT_MS", "2000")

    def backend(request: httpx.Request) -> httpx.Response:
        hits.append(request.url.path)
        return httpx.Response(200, json={"ok": True})

    upstream = httpx.AsyncClient(transport=httpx.MockTransport(backend), base_url="http://demo_api")
    app = create_app(redis=redis, upstream=upstream, public_key=keypair[1], hmac_key=HMAC)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as c:
        yield c
    await upstream.aclose()


async def publish(redis):
    """What the admin publisher writes: the route table, the company rules and the mode. Not the ready marker."""
    data = json.dumps([r.model_dump() for r in ROUTES])
    await redis.set(keys.routes(), data)
    await redis.incr(keys.routes_version())
    await redis.set(keys.rules("acme"), data)
    await redis.hset(keys.settings("acme"), mapping={"mode": "block", "config_version": "1"})


async def seed(redis):
    """Publishes the access table and marks acme ready, as a completed rebuild would."""
    await publish(redis)
    await redis.set(rebuild.ready_key("acme"), await rebuild.run_id(redis))


async def wait_ready(redis, company="acme"):
    for _ in range(200):
        if await redis.get(rebuild.ready_key(company)) == await rebuild.run_id(redis):
            return
        await asyncio.sleep(0.01)
    raise AssertionError("rebuild did not set the ready marker")


async def test_flushall_refuses_signed_in_request_until_state_is_back(gw, redis, token, hits, monkeypatch):
    monkeypatch.setattr(rebuild, "REBUILD_WAIT", 0)
    await seed(redis)
    assert (await gw.get("/cart", headers={"Authorization": f"Bearer {token()}"})).status_code == 200

    await redis.flushall()
    await publish(redis)
    r = await gw.get("/cart", headers={"Authorization": f"Bearer {token()}"})
    assert r.status_code == 503
    assert hits == ["/cart"]          # only the request served before the flush reached the backend
    await wait_ready(redis)
    assert (await gw.get("/cart", headers={"Authorization": f"Bearer {token()}"})).status_code == 200


async def test_flushall_refuses_public_read_too(gw, redis, hits):
    # Contract: a safe public read passes (flagged) only while the route table is available.
    await seed(redis)
    await redis.flushall()
    r = await gw.get("/products")
    assert r.status_code == 503
    assert hits == []


async def test_between_flush_and_ready_marker_every_protected_request_gets_503(gw, redis, token, hits, fake_pg):
    # Proves: while the rebuild is held, no protected request reaches the backend; after the marker, they pass.
    await seed(redis)
    await redis.flushall()
    await publish(redis)
    fake_pg.gate.clear()                   # the rebuild cannot finish yet
    try:
        for _ in range(3):
            r = await gw.get("/cart", headers={"Authorization": f"Bearer {token()}"})
            assert r.status_code == 503
        assert hits == []
        assert not await redis.exists(rebuild.ready_key("acme"))
    finally:
        fake_pg.gate.set()
    await wait_ready(redis)
    assert (await gw.get("/cart", headers={"Authorization": f"Bearer {token()}"})).status_code == 200
    assert hits == ["/cart"]


async def test_rebuild_keeps_used_coupon_and_payment_used(gw, redis, fake_pg):
    # Proves: a coupon and a payment settled in PostgreSQL stay used after Redis is flushed and rebuilt.
    await seed(redis)
    coupon = rebuild.coupon_reference("u-acme-c1", "WELCOME10")
    assert await rebuild.claim("acme", "coupon", coupon) is True
    await rebuild.settle("acme", "coupon", coupon)
    assert await rebuild.claim("acme", "payment", "pay-1") is True
    await rebuild.settle("acme", "payment", "pay-1")

    await redis.flushall()
    await rebuild.ready(redis, "acme")          # starts the rebuild, as the first refused request does
    await wait_ready(redis)

    assert await rebuild.claim("acme", "coupon", coupon) is False
    assert await rebuild.claim("acme", "payment", "pay-1") is False


async def test_rebuild_keeps_revocations_locks_and_owners(gw, redis, token, fake_pg, monkeypatch):
    monkeypatch.setattr(rebuild, "REBUILD_WAIT", 0)
    # Proves: a revoked session, a locked user and an owner written before the loss are back after the rebuild.
    await seed(redis)
    await rebuild.record_revocation("acme", session_ref("sid-revoked"), "u-acme-c1", 600)
    await rebuild.record_lock("acme", "u-acme-locked", 900)
    await rebuild.record_owner("acme", "object", "o-1", "u-acme-c1")

    await redis.flushall()
    await publish(redis)
    r = await gw.get("/cart", headers={"Authorization": f"Bearer {token(sid='sid-revoked')}"})
    assert r.status_code == 503                 # refused until the rebuild is done, never served
    await wait_ready(redis)

    r = await gw.get("/cart", headers={"Authorization": f"Bearer {token(sid='sid-revoked')}"})
    assert r.status_code == 401
    r = await gw.get("/cart", headers={"Authorization": f"Bearer {token(user='u-acme-locked', sid='sid-other')}"})
    assert r.status_code == 403
    assert await redis.hgetall(keys.owner("object", "o-1")) == {"company": "acme", "owner": "u-acme-c1"}


async def test_twenty_parallel_claims_give_one_success(fake_pg):
    # Proves: 20 concurrent claims on one coupon yield exactly one success (PostgreSQL decides, not Redis).
    ref = rebuild.coupon_reference("u-acme-c1", "FEST20")
    results = await asyncio.gather(*[rebuild.claim("acme", "coupon", ref) for _ in range(20)])
    assert sum(results) == 1


async def test_postgres_down_refuses_sensitive_action_with_503(gw, redis, token, hits, fake_pg):
    # Proves: with PostgreSQL unreachable, a coupon claim fails closed with 503 and never reaches the backend.
    await seed(redis)
    fake_pg.down = True
    r = await gw.post("/coupons/apply", json={"order_id": "o-1", "code": "WELCOME10"},
                      headers={"Authorization": f"Bearer {token()}"})
    assert r.status_code == 503
    assert hits == []


def test_lost_counters_are_stated_as_a_limit_in_readme():
    # Proves: the README states that lost Redis counters (attempts, rate, risk) restart from zero.
    lines = (ROOT / "README.md").read_text(encoding="utf-8").splitlines()
    assert any("zero" in line and "counter" in line and "attempts" in line for line in lines)


async def test_marker_written_by_another_run_is_rebuilt(gw, redis, token, hits, monkeypatch):
    monkeypatch.setattr(rebuild, "REBUILD_WAIT", 0)
    # Proves: a marker from another run (failover, restored snapshot) is not trusted; the company is rebuilt first.
    await seed(redis)
    await redis.set(rebuild.ready_key("acme"), "run-of-a-restored-snapshot")
    r = await gw.get("/cart", headers={"Authorization": f"Bearer {token()}"})
    assert r.status_code == 503
    assert hits == []
    await wait_ready(redis)
    assert (await gw.get("/cart", headers={"Authorization": f"Bearer {token()}"})).status_code == 200


async def test_unknown_route_with_revoked_session_waits_for_rebuild_in_alert_mode(gw, redis, token, hits, fake_pg, monkeypatch):
    monkeypatch.setattr(rebuild, "REBUILD_WAIT", 0)
    # Proves: alert mode does not forward an unknown route with a verified token before the rebuild; the revocation
    # held in PostgreSQL applies once the company is rebuilt.
    await seed(redis)
    await redis.hset(keys.settings("acme"), mapping={"mode": "alert"})
    await rebuild.record_revocation("acme", session_ref("sid-unknown"), "u-acme-c1", 600)
    await redis.flushall()
    await publish(redis)
    await redis.hset(keys.settings("acme"), mapping={"mode": "alert"})
    headers = {"Authorization": f"Bearer {token(sid='sid-unknown')}"}
    r = await gw.get("/no-such-route", headers=headers)
    assert r.status_code == 503
    assert hits == []
    await wait_ready(redis)
    assert (await gw.get("/no-such-route", headers=headers)).status_code == 401
    assert hits == []


async def test_refused_or_failed_payment_claim_puts_payment_back_to_paid(gw, redis, token, hits, fake_pg):
    # Proves: a payment whose PostgreSQL claim fails or is refused is paid again in Redis, so it is not lost.
    await seed(redis)
    key = keys.payment("acme", "pay-1")
    await redis.hset(key, mapping={"state": "paid", "order_id": "o-1", "user": "u-acme-c1", "amount": "100"})
    auth = {"Authorization": f"Bearer {token()}"}

    fake_pg.down = True
    assert (await gw.post("/orders/o-1/confirm", json={"payment_id": "pay-1"}, headers=auth)).status_code == 503
    assert await redis.hget(key, "state") == "paid"

    fake_pg.down = False
    fake_pg.claims[("acme", "payment", "pay-1")] = "settled"
    assert (await gw.post("/orders/o-1/confirm", json={"payment_id": "pay-1"}, headers=auth)).status_code == 403
    assert await redis.hget(key, "state") == "paid"
    assert hits == []

    del fake_pg.claims[("acme", "payment", "pay-1")]
    assert (await gw.post("/orders/o-1/confirm", json={"payment_id": "pay-1"}, headers=auth)).status_code == 200
    assert await redis.hget(key, "state") == "used"
    assert hits == ["/orders/o-1/confirm"]


async def test_abandoned_claim_is_released_when_postgres_is_slow(fake_pg, monkeypatch):
    # Proves: a claim that outlives its budget is released when it lands, so the refused request does not burn it.
    monkeypatch.setattr(rebuild, "CLAIM_BUDGET", 0.05)
    ref = ("acme", "payment", "pay-slow")
    fake_pg.gate.clear()                             # PostgreSQL answers only after the budget is spent
    with pytest.raises(asyncio.TimeoutError):
        await rebuild.claim("acme", "payment", "pay-slow")
    fake_pg.gate.set()
    for _ in range(200):
        if fake_pg.claims.get(ref) == "released":
            break
        await asyncio.sleep(0.01)
    assert fake_pg.claims.get(ref) == "released"
    assert await rebuild.claim("acme", "payment", "pay-slow") is True


async def test_third_denial_revokes_and_counts_while_postgres_is_down(gw, redis, token, hits, fake_pg):
    # Proves: Redis takes the revocation and its counter first, so a PostgreSQL failure cannot skip them.
    await seed(redis)
    await redis.hset(keys.owner("order", "o-other"), mapping={"company": "acme", "owner": "u-acme-other"})
    fake_pg.down = True
    headers = {"Authorization": f"Bearer {token(sid='sid-probe')}"}
    for _ in range(3):
        await gw.get("/orders/o-other", headers=headers)
    assert hits == []
    assert await redis.exists(keys.revoked("acme", session_ref("sid-probe")))
    assert await redis.get(keys.revocations("acme", "u-acme-c1")) == "1"


async def test_creator_keeps_access_to_own_object_while_postgres_is_down(redis, keypair, token, fake_pg, monkeypatch):
    # Proves: the owner is written to Redis before PostgreSQL, so the creator can still read the object.
    monkeypatch.setenv("HORKOS_CHECK_TIMEOUT_MS", "2000")
    await publish(redis)

    def backend(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            return httpx.Response(201, json={"id": "o-new"})
        return httpx.Response(200, json={"ok": True})

    upstream = httpx.AsyncClient(transport=httpx.MockTransport(backend), base_url="http://demo_api")
    app = create_app(redis=redis, upstream=upstream, public_key=keypair[1], hmac_key=HMAC)
    await seed(redis)
    fake_pg.down = True
    auth = {"Authorization": f"Bearer {token()}"}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as c:
        assert (await c.post("/orders", json={}, headers=auth)).status_code == 201
        assert (await c.get("/orders/o-new", headers=auth)).status_code == 200
    await upstream.aclose()


async def test_two_workers_on_one_redis_share_the_marker_and_both_serve(fake_pg):
    # Proves: the gateway runs several uvicorn workers on one Redis. A marker written by one worker is accepted by the
    # other, so neither refuses in a loop and neither rebuilds again.
    server = fakeredis.FakeServer()
    worker_a = fakeredis.FakeAsyncRedis(server=server, decode_responses=True)
    worker_b = fakeredis.FakeAsyncRedis(server=server, decode_responses=True)
    assert await rebuild.run_id(worker_a) == await rebuild.run_id(worker_b)
    assert await rebuild.ready(worker_a, "acme") is False           # worker A starts the rebuild
    await wait_ready(worker_a)
    assert await rebuild.ready(worker_b, "acme") is True
    assert await rebuild.ready(worker_a, "acme") is True
    assert rebuild._inflight == set()


async def test_changed_redis_run_id_refuses_rebuilds_then_serves(fake_pg):
    # Proves: a Redis restart (new run_id) makes the old marker stale: 503, one rebuild, then the company is served.
    old = fakeredis.FakeAsyncRedis(decode_responses=True)
    await old.set(rebuild.ready_key("acme"), await rebuild.run_id(old))
    new = fakeredis.FakeAsyncRedis(decode_responses=True)           # a restarted Redis: new run_id, marker missing
    await new.set(rebuild.ready_key("acme"), await rebuild.run_id(old))   # the stale marker survived the restart
    assert await rebuild.run_id(new) != await rebuild.run_id(old)
    assert await rebuild.ready(new, "acme") is False
    await wait_ready(new)
    assert await rebuild.ready(new, "acme") is True


class _UnreadableRedis:
    async def info(self, *args):
        raise ConnectionError("INFO is not allowed for this user")


async def test_unreadable_run_id_refuses_without_rebuild(fake_pg):
    # Proves: when the run_id cannot be read, the marker cannot be checked: refuse (503) and start no rebuild.
    redis = _UnreadableRedis()
    assert await rebuild.run_id(redis) is None
    assert await rebuild.ready(redis, "acme") is False
    assert rebuild._inflight == set()
