"""Durable state (issue #32, decisions D22 and D23): Redis loss must never serve protected requests unchecked,
and PostgreSQL decides coupon and payment claims.

In process with fakeredis, a counting fake upstream and an in-memory stand-in for the PostgreSQL calls that
gateway/rebuild.py makes (claims, revocations, locks, owners). No Docker, no live database. The fake keeps the
unique-key and final-state rules of the claims table in Python; the real constraints are proven only by the
live database tests (tests/test_db_live.py), which are not run here.
"""
import asyncio
import json
import threading
from pathlib import Path

import httpx
import pytest

from common import keys
from common.events import session_ref
from common.rules import Rule
from gateway import rebuild
from gateway.app import create_app

HMAC = b"durable-state-test-hmac"
CART = Rule(operation="GET /cart", method="GET", path="/cart", roles=["customer"], approved=True)
PRODUCTS = Rule(operation="GET /products", method="GET", path="/products", public=True,
                sensitivity="public_read", approved=True)
COUPON = Rule(operation="POST /coupons/apply", method="POST", path="/coupons/apply", roles=["customer"],
              flow="coupon", approved=True)
ROUTES = [CART, PRODUCTS, COUPON]
ROOT = Path(__file__).resolve().parents[1]


class FakePG:
    """Rows the rebuild reads and writes, keyed by company. Claims follow the rules in gateway/rebuild.py:
    one claim per (company, kind, reference); a settled or claimed reference cannot be claimed again."""

    def __init__(self):
        self.claims = {}          # (company, kind, reference) -> state
        self.revocations = []     # (company, session_ref, user, ttl)
        self.locks = []           # (company, user, ttl)
        self.owners = {}          # (company, type, id) -> owner
        self.gate = threading.Event()
        self.gate.set()           # clear it to hold the rebuild, as a slow PostgreSQL would
        self.down = False
        self.mutex = threading.Lock()


class FakeCursor:
    def __init__(self, pg: FakePG, company: str):
        self.pg, self.company, self.rows = pg, company, []

    def execute(self, sql, params=()):
        pg, s = self.pg, " ".join(sql.split())
        self.rows = []
        if s.startswith("UPDATE claims SET state = 'claimed'"):
            k = tuple(params)
            if pg.claims.get(k) == "released":
                pg.claims[k] = "claimed"
                self.rows = [(1,)]
        elif s.startswith("INSERT INTO claims"):
            k = tuple(params[:3])
            if k not in pg.claims:
                pg.claims[k] = "claimed"
                self.rows = [(1,)]
        elif s.startswith("UPDATE claims SET state = 'settled'"):
            k = tuple(params)
            if pg.claims.get(k) == "claimed":
                pg.claims[k] = "settled"
        elif s.startswith("UPDATE claims SET state = 'released'"):
            k = tuple(params)
            if pg.claims.get(k) == "claimed":
                pg.claims[k] = "released"
        elif s.startswith("INSERT INTO object_owners"):
            _, _, type_, id_, owner = params
            pg.owners.setdefault((self.company, type_, id_), owner)
        elif s.startswith("INSERT INTO revocations"):
            _, ref, user, ttl = params
            pg.revocations.append((self.company, ref, user, ttl))
        elif s.startswith("INSERT INTO locks"):
            _, user, ttl = params
            pg.locks.append((self.company, user, ttl))
        elif s.startswith("SELECT session_ref"):
            self.rows = [(r, t) for c, r, _, t in pg.revocations if c == self.company]
        elif s.startswith("SELECT user_id"):
            self.rows = [(u, t) for c, u, t in pg.locks if c == self.company]
        elif s.startswith("SELECT type, id, owner"):
            self.rows = [(t, i, o) for (c, t, i), o in pg.owners.items() if c == self.company]

    def fetchone(self):
        return self.rows[0] if self.rows else None

    def fetchall(self):
        return self.rows


@pytest.fixture
def pg(monkeypatch):
    fake = FakePG()

    def fake_query(company, fn):
        if fake.down:
            raise ConnectionError("postgres down")
        fake.gate.wait()
        with fake.mutex:
            return fn(FakeCursor(fake, company))

    monkeypatch.setattr(rebuild, "_query", fake_query)
    rebuild._inflight.clear()
    return fake


@pytest.fixture
def hits():
    return []


@pytest.fixture
async def gw(redis, keypair, hits, pg, monkeypatch):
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
    await redis.set(rebuild.ready_key("acme"), "run-before-flush")


async def wait_ready(redis, company="acme"):
    for _ in range(200):
        if await redis.exists(rebuild.ready_key(company)):
            return
        await asyncio.sleep(0.01)
    raise AssertionError("rebuild did not set the ready marker")


async def test_flushall_refuses_signed_in_request_until_state_is_back(gw, redis, token, hits):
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


async def test_between_flush_and_ready_marker_every_protected_request_gets_503(gw, redis, token, hits, pg):
    # Proves: while the rebuild is held, no protected request reaches the backend; after the marker, they pass.
    await seed(redis)
    await redis.flushall()
    await publish(redis)
    pg.gate.clear()                   # the rebuild cannot finish yet
    try:
        for _ in range(3):
            r = await gw.get("/cart", headers={"Authorization": f"Bearer {token()}"})
            assert r.status_code == 503
        assert hits == []
        assert not await redis.exists(rebuild.ready_key("acme"))
    finally:
        pg.gate.set()
    await wait_ready(redis)
    assert (await gw.get("/cart", headers={"Authorization": f"Bearer {token()}"})).status_code == 200
    assert hits == ["/cart"]


async def test_rebuild_keeps_used_coupon_and_payment_used(gw, redis, pg):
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


async def test_rebuild_keeps_revocations_locks_and_owners(gw, redis, token, pg):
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


async def test_twenty_parallel_claims_give_one_success(pg):
    # Proves: 20 concurrent claims on one coupon yield exactly one success (PostgreSQL decides, not Redis).
    ref = rebuild.coupon_reference("u-acme-c1", "FEST20")
    results = await asyncio.gather(*[rebuild.claim("acme", "coupon", ref) for _ in range(20)])
    assert sum(results) == 1


async def test_postgres_down_refuses_sensitive_action_with_503(gw, redis, token, hits, pg):
    # Proves: with PostgreSQL unreachable, a coupon claim fails closed with 503 and never reaches the backend.
    await seed(redis)
    pg.down = True
    r = await gw.post("/coupons/apply", json={"order_id": "o-1", "code": "WELCOME10"},
                      headers={"Authorization": f"Bearer {token()}"})
    assert r.status_code == 503
    assert hits == []


def test_lost_counters_are_stated_as_a_limit_in_readme():
    # Proves: the README states that lost Redis counters (attempts, rate, risk) restart from zero.
    lines = (ROOT / "README.md").read_text(encoding="utf-8").splitlines()
    assert any("zero" in line and "counter" in line and "attempts" in line for line in lines)
