"""Failover gate (#49), in process: fakeredis, a counting fake upstream, the in-memory PostgreSQL stand-in.

Covers the parts that can be stopped without Docker: a Redis primary change, one gateway copy behind a load balancer,
and the share grants the admin sweep restores. The live drill (tools/failover_test.py) covers the containers,
PostgreSQL and the record writer, and is run by QA on the compose stack, not here.
"""
import asyncio
import contextlib
import json
import time
from types import SimpleNamespace

import fakeredis
import httpx

from admin import routes_shares
from common import keys
from common.events import session_ref
from common.rules import Rule
from gateway import rebuild
from gateway.app import create_app
from tests.test_gateway_failclosed import HMAC

CART = Rule(operation="GET /cart", method="GET", path="/cart", roles=["customer"], approved=True)
RUN_OLD, RUN_NEW = "run-old", "run-new"


def bearer(tok: str) -> dict:
    return {"Authorization": f"Bearer {tok}"}


async def publish_rules(redis):
    """The admin publisher's writes: route table, company rules and mode. It does not set the ready marker."""
    data = json.dumps([CART.model_dump()])
    await redis.set(keys.routes(), data)
    await redis.incr(keys.routes_version())
    await redis.set(keys.rules("acme"), data)
    await redis.hset(keys.settings("acme"), mapping={"mode": "block", "config_version": "1"})


def make_gateway(redis, keypair, hits):
    def backend(request: httpx.Request) -> httpx.Response:
        hits.append(request.url.path)
        return httpx.Response(200, json={"ok": True})

    upstream = httpx.AsyncClient(transport=httpx.MockTransport(backend), base_url="http://demo_api")
    app = create_app(redis=redis, upstream=upstream, public_key=keypair[1], hmac_key=HMAC)
    client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway")
    return client, upstream


async def wait_for_ok(client, token, started, limit=300):
    """Polls a signed-in request until it is served. Returns seconds since `started` (the recovery time)."""
    for _ in range(limit):
        r = await client.get("/cart", headers=bearer(token))
        if r.status_code == 200:
            return time.monotonic() - started
        assert r.status_code == 503, f"expected a refusal while recovering, got {r.status_code}"
        await asyncio.sleep(0.01)
    raise AssertionError("protection did not resume")


async def test_redis_primary_change_refuses_then_resumes_without_forwarding(
        redis, keypair, token, monkeypatch, fake_pg):
    # Redis primary change: the promoted copy has another run_id, a stale marker, and lost its keys.
    state = {"run": RUN_OLD}

    async def fake_run_id(_redis):
        return state["run"]

    monkeypatch.setattr(rebuild, "run_id", fake_run_id)
    monkeypatch.setenv("HORKOS_CHECK_TIMEOUT_MS", "2000")
    hits = []
    client, upstream = make_gateway(redis, keypair, hits)
    try:
        await publish_rules(redis)
        await redis.set(rebuild.ready_key("acme"), RUN_OLD)
        await rebuild.record_revocation("acme", session_ref("sid-revoked"), "u-acme-c1", 600)
        assert (await client.get("/cart", headers=bearer(token()))).status_code == 200
        assert hits == ["/cart"]

        fake_pg.gate.clear()                        # hold the rebuild, as a slow PostgreSQL would
        started = time.monotonic()
        state["run"] = RUN_NEW                      # failover
        await redis.flushall()
        await publish_rules(redis)
        await redis.set(rebuild.ready_key("acme"), RUN_OLD)   # stale marker from the old run
        before = len(hits)
        try:
            for _ in range(3):                      # the failover window: every protected request is refused
                assert (await client.get("/cart", headers=bearer(token()))).status_code == 503
        finally:
            fake_pg.gate.set()
        assert len(hits) == before, "no protected request may reach the backend during failover"

        recovery_s = await wait_for_ok(client, token(), started)
        assert 0 <= recovery_s < 10, f"recovery took {recovery_s:.2f}s"
        assert len(hits) == before + 1

        # The revoked session is restored from PostgreSQL and still refused after recovery, never forwarded.
        r = await client.get("/cart", headers=bearer(token(sid="sid-revoked")))
        assert r.status_code == 401
        assert len(hits) == before + 1
    finally:
        fake_pg.gate.set()
        await client.aclose()
        await upstream.aclose()


async def test_one_gateway_copy_stopped_other_copy_keeps_every_check(redis, keypair, token, fake_pg):
    # Two gateway copies on one Redis behind a load balancer. Copy A is stopped; B takes all traffic.
    server = fakeredis.FakeServer()
    redis_a = fakeredis.FakeAsyncRedis(server=server, decode_responses=True)
    redis_b = fakeredis.FakeAsyncRedis(server=server, decode_responses=True)
    hits = []
    client_a, upstream_a = make_gateway(redis_a, keypair, hits)
    client_b, upstream_b = make_gateway(redis_b, keypair, hits)
    try:
        await publish_rules(redis_a)
        await redis_a.set(rebuild.ready_key("acme"), await rebuild.run_id(redis_a))
        await redis_a.set(keys.revoked("acme", session_ref("sid-rev")), "1")

        await client_a.aclose()                     # copy A stopped
        await upstream_a.aclose()

        r = await client_b.get("/cart", headers=bearer(token(sid="sid-rev")))
        assert r.status_code == 401                 # the survivor still checks the revocation
        assert hits == []
        r = await client_b.get("/cart", headers=bearer(token()))
        assert r.status_code == 200
        assert hits == ["/cart"]
    finally:
        await client_b.aclose()
        await upstream_b.aclose()


async def test_owners_locks_and_claims_survive_redis_loss(redis, keypair, token, fake_pg):
    # Owners, locks, used coupon and payment are written to PostgreSQL first, so a Redis loss does not undo them.
    hits = []
    client, upstream = make_gateway(redis, keypair, hits)
    try:
        await publish_rules(redis)
        await redis.set(rebuild.ready_key("acme"), await rebuild.run_id(redis))
        await rebuild.record_owner("acme", "object", "o-1", "u-acme-c1")
        await rebuild.record_lock("acme", "u-acme-locked", 900)
        coupon = rebuild.coupon_reference("u-acme-c1", "WELCOME10")
        assert await rebuild.claim("acme", "coupon", coupon) is True
        await rebuild.settle("acme", "coupon", coupon)
        assert await rebuild.claim("acme", "payment", "pay-1") is True
        await rebuild.settle("acme", "payment", "pay-1")

        await redis.flushall()                      # the failover loses Redis
        await publish_rules(redis)                  # the admin publisher writes the rules back, not the user
        await rebuild.ready(redis, "acme")          # the first refused request starts the rebuild
        for _ in range(300):
            if await redis.get(rebuild.ready_key("acme")) == await rebuild.run_id(redis):
                break
            await asyncio.sleep(0.01)

        assert await redis.hgetall(keys.owner("object", "o-1")) == {"company": "acme", "owner": "u-acme-c1"}
        r = await client.get("/cart", headers=bearer(token(user="u-acme-locked", sid="sid-x")))
        assert r.status_code == 403
        assert await rebuild.claim("acme", "coupon", coupon) is False
        assert await rebuild.claim("acme", "payment", "pay-1") is False
    finally:
        await client.aclose()
        await upstream.aclose()


class _Cursor:
    def __init__(self, rows):
        self.rows, self.out = rows, []

    def execute(self, sql, params=()):
        self.out = [r for r in self.rows if r[1] == params[0]]
        return self

    def fetchall(self):
        return self.out


class _Store:
    """The share_grants rows the admin sweep reads: (grant_id, company, type, object, grantee, level, expiry, withdrawn)."""

    def __init__(self, rows):
        self.rows, self.audits = rows, []

    @contextlib.contextmanager
    def transaction(self, company):
        yield _Cursor(self.rows)

    def audit(self, company, actor, action, target, detail):
        self.audits.append((company, action, target))


async def test_share_grants_restored_after_redis_loss_and_withdrawn_ones_stay_gone(redis):
    # Share grants live only in Redis for the gateway. The admin sweep rebuilds them from the store after a loss.
    expires = int(time.time()) + 3600
    store = _Store([
        ("g-live", "acme", "order", "ord-1001", "u-acme-c2", "read", expires, False),
        ("g-gone", "acme", "order", "ord-1003", "u-acme-c2", "read", expires, True),
    ])
    app = SimpleNamespace(state=SimpleNamespace(redis=redis, store=store, users={}, grant_lock=asyncio.Lock()))
    await routes_shares.reconcile(app)
    live = keys.grant("acme", "order", "ord-1001", "u-acme-c2")
    gone = keys.grant("acme", "order", "ord-1003", "u-acme-c2")
    assert await redis.hget(live, "grant_id") == "g-live"

    await redis.flushall()                          # the failover loses the grant keys
    await routes_shares.reconcile(app)

    assert await redis.hget(live, "grant_id") == "g-live"
    assert await redis.hget(live, "level") == "read"
    assert await redis.exists(gone) == 0, "a withdrawn grant must not come back"

    store.rows[0] = store.rows[0][:7] + (True,)     # withdrawn in the store
    await routes_shares.reconcile(app)
    assert await redis.exists(live) == 0
