"""Ticket #231: legitimate reads must not answer 503 CHECK_FAILED on a cold path after a fresh start.

The first requests after start, and the first read of each route, must answer 200 for the owner and 403 for another
company's record, with a cold Redis connection in place. A check that really fails must still answer 503 and must
not forward the request. A protected request waits up to REBUILD_WAIT for the company's rebuild; the revocation check
still decides after the wait.
"""
import asyncio

import httpx

from common import keys
from common.events import session_ref
from common.rules import ObjectRef, Rule
from gateway import pipeline, rebuild
from gateway.app import create_app as gateway_app
from gateway.checks import ownership, revocation, role  # noqa: E402
from tests.test_check_timeout_196 import ColdRedis

ORDER_RULE = Rule(operation="GET /orders/{order_id}", method="GET", path="/orders/{order_id}", approved=True,
                  roles=["customer"], object_refs=[ObjectRef(type="order", location="path", name="order_id")])
PROFILE_RULE = Rule(operation="GET /users/{user_id}/profile", method="GET", path="/users/{user_id}/profile",
                    approved=True, roles=["customer"],
                    object_refs=[ObjectRef(type="user", location="path", name="user_id")])
OWN_USER = "u-acme-c1"


class _DeadPipeline:
    """Every round trip fails, as when Redis is down."""

    def __init__(self, inner):
        self._inner = inner

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    def __getattr__(self, name):
        return getattr(self._inner, name)

    async def execute(self, *args, **kwargs):
        raise ConnectionError("redis down")


class _Outage:
    """Delegates to the fake client, but its check pipelines fail once the outage is switched on."""

    def __init__(self, inner):
        self._inner, self.down = inner, False

    def __getattr__(self, name):
        return getattr(self._inner, name)

    def pipeline(self, **kwargs):
        p = self._inner.pipeline(**kwargs)
        return _DeadPipeline(p) if self.down else p


async def _setup(redis, publish, monkeypatch):
    monkeypatch.setenv("HORKOS_CHECK_TIMEOUT_MS", "50")
    monkeypatch.setattr(pipeline, "PIPELINE", [revocation, role, ownership])
    await publish([ORDER_RULE, PROFILE_RULE], company="acme", mode="block")
    await redis.hset(keys.owner("order", "o-1"), mapping={"company": "acme", "owner": OWN_USER})
    await redis.hset(keys.owner("order", "o-9"), mapping={"company": "globex", "owner": "u-globex-c1"})
    await redis.hset(keys.owner("user", OWN_USER), mapping={"company": "acme", "owner": OWN_USER})


def _upstream(calls):
    def ok(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        return httpx.Response(200, json={"ok": True})
    return httpx.AsyncClient(transport=httpx.MockTransport(ok), base_url="http://demo_api")


async def _cold_start(redis, publish, monkeypatch):
    """_setup, then no ready marker: the state a fresh Redis leaves before the company's rebuild."""
    await _setup(redis, publish, monkeypatch)
    await redis.delete(rebuild.ready_key("acme"))


async def _settle():
    """Waits until no rebuild is running, so a test does not leave a background task behind."""
    for _ in range(500):
        if "acme" not in rebuild._inflight:
            return
        await asyncio.sleep(0.01)
    raise AssertionError("rebuild still running")


async def test_first_reads_after_fresh_start_and_of_each_route_are_served(redis, keypair, token, publish, monkeypatch):
    await _setup(redis, publish, monkeypatch)
    calls = []
    upstream = _upstream(calls)
    app = gateway_app(redis=ColdRedis(redis, cold_seconds=0.15), upstream=upstream,
                      public_key=keypair[1], hmac_key=b"k" * 32)
    headers = {"Authorization": f"Bearer {token(user=OWN_USER)}"}
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as c:
            own_order = await c.get("/orders/o-1", headers=headers)          # first request after start
            own_profile = await c.get(f"/users/{OWN_USER}/profile", headers=headers)  # first read of this route
            other_order = await c.get("/orders/o-9", headers=headers)        # first read of the order route, other company
            again = await c.get("/orders/o-1", headers=headers)
    await upstream.aclose()
    assert own_order.status_code == 200, own_order.text
    assert own_profile.status_code == 200, own_profile.text
    assert other_order.status_code == 403, other_order.text
    assert again.status_code == 200, again.text
    for r in (own_order, own_profile, other_order):
        assert "CHECK_FAILED" not in r.text
    assert calls == ["/orders/o-1", f"/users/{OWN_USER}/profile", "/orders/o-1"], \
        "only the owner's reads may reach the API"


async def test_redis_outage_during_checks_still_fails_closed(redis, keypair, token, publish, monkeypatch):
    await _setup(redis, publish, monkeypatch)
    calls = []
    upstream = _upstream(calls)
    outage = _Outage(redis)
    app = gateway_app(redis=outage, upstream=upstream, public_key=keypair[1], hmac_key=b"k" * 32)
    headers = {"Authorization": f"Bearer {token(user=OWN_USER)}"}
    outage.down = True
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as c:
        r = await c.get("/orders/o-1", headers=headers)
    await upstream.aclose()
    assert r.status_code == 503 and r.json()["error"] == "unavailable"
    assert calls == [], "a request whose checks could not run must not be forwarded"


async def test_rebuild_finishing_within_the_wait_serves_the_first_request(redis, keypair, token, publish, monkeypatch,
                                                                          fake_pg):
    # Fresh start: no ready marker yet. The first request waits for the rebuild, which finishes in time: 200.
    # Without the wait this request was refused at once with 503.
    await _cold_start(redis, publish, monkeypatch)
    calls = []
    upstream = _upstream(calls)
    app = gateway_app(redis=redis, upstream=upstream, public_key=keypair[1], hmac_key=b"k" * 32)
    headers = {"Authorization": f"Bearer {token(user=OWN_USER)}"}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as c:
        r = await c.get("/orders/o-1", headers=headers)
    await upstream.aclose()
    assert r.status_code == 200, r.text
    assert calls == ["/orders/o-1"]


async def test_revoked_session_on_the_first_request_after_start_is_refused(redis, keypair, token, publish, monkeypatch,
                                                                           fake_pg):
    await _cold_start(redis, publish, monkeypatch)
    await rebuild.record_revocation("acme", session_ref("sid-cold"), OWN_USER, 600)
    calls = []
    upstream = _upstream(calls)
    app = gateway_app(redis=redis, upstream=upstream, public_key=keypair[1], hmac_key=b"k" * 32)
    headers = {"Authorization": f"Bearer {token(user=OWN_USER, sid='sid-cold')}"}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as c:
        r = await c.get("/orders/o-1", headers=headers)
    await upstream.aclose()
    assert r.status_code == 401, r.text
    assert calls == [], "a revoked session must not reach the API on the first request"


async def test_locked_user_on_the_first_request_after_start_is_refused(redis, keypair, token, publish, monkeypatch,
                                                                       fake_pg):
    await _cold_start(redis, publish, monkeypatch)
    await rebuild.record_lock("acme", "u-acme-locked", 900)
    calls = []
    upstream = _upstream(calls)
    app = gateway_app(redis=redis, upstream=upstream, public_key=keypair[1], hmac_key=b"k" * 32)
    headers = {"Authorization": f"Bearer {token(user='u-acme-locked', sid='sid-other')}"}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as c:
        r = await c.get("/orders/o-1", headers=headers)
    await upstream.aclose()
    assert r.status_code == 403, r.text
    assert calls == [], "a locked user must not reach the API on the first request"


async def test_rebuild_held_past_the_wait_refuses_with_503(redis, keypair, token, publish, monkeypatch, fake_pg):
    await _cold_start(redis, publish, monkeypatch)
    monkeypatch.setattr(rebuild, "REBUILD_WAIT", 0.05)
    calls = []
    upstream = _upstream(calls)
    app = gateway_app(redis=redis, upstream=upstream, public_key=keypair[1], hmac_key=b"k" * 32)
    headers = {"Authorization": f"Bearer {token(user=OWN_USER)}"}
    fake_pg.gate.clear()                    # the rebuild cannot finish within the wait
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as c:
            r = await c.get("/orders/o-1", headers=headers)
    finally:
        fake_pg.gate.set()
    await _settle()
    await upstream.aclose()
    assert r.status_code == 503, r.text
    assert calls == [], "the backend must not be reached before the marker exists"


async def test_failed_rebuild_refuses_with_503(redis, keypair, token, publish, monkeypatch, fake_pg):
    await _cold_start(redis, publish, monkeypatch)
    fake_pg.down = True                     # the rebuild cannot read PostgreSQL, so no marker is written
    calls = []
    upstream = _upstream(calls)
    app = gateway_app(redis=redis, upstream=upstream, public_key=keypair[1], hmac_key=b"k" * 32)
    headers = {"Authorization": f"Bearer {token(user=OWN_USER)}"}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as c:
        r = await c.get("/orders/o-1", headers=headers)
    await _settle()
    await upstream.aclose()
    assert r.status_code == 503, r.text
    assert calls == [], "a failed rebuild must not let the request reach the API"
    assert not await redis.exists(rebuild.ready_key("acme"))
