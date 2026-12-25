"""Ticket #196: a legitimate request must not answer 503 because its first connection was cold.

The check timeout (HORKOS_CHECK_TIMEOUT_MS, 50 ms in compose) must keep failing closed for a check that really
hangs, but a cold connection's setup time must not count against a check that is working.
"""
import asyncio
import time
from types import SimpleNamespace

import httpx

from common import keys
from common.rules import ObjectRef, Rule
from gateway import pipeline
from gateway.app import create_app as gateway_app
from gateway.checks import ownership, revocation, role  # noqa: E402

OWNER_RULE = Rule(operation="GET /orders/{order_id}", method="GET", path="/orders/{order_id}", approved=True,
                  roles=["customer"], object_refs=[ObjectRef(type="order", location="path", name="order_id")])
OWNER_TOKEN_USER = "u-acme-c1"


class ColdRedis:
    """Wraps the fake client. The first pipeline round trip costs more than the 50 ms check timeout, as a new
    connection with TLS and Sentinel discovery does. Every later call is fast. Everything else is delegated."""

    def __init__(self, inner, cold_seconds: float):
        self._inner, self._cold = inner, cold_seconds

    def __getattr__(self, name):
        return getattr(self._inner, name)

    def pipeline(self, **kwargs):
        return _ColdPipeline(self, self._inner.pipeline(**kwargs))

    async def ping(self, *args, **kwargs):          # the gateway's startup warm-up uses ping
        await self._warm_up_once()
        return await self._inner.ping(*args, **kwargs)

    async def _warm_up_once(self):
        if self._cold:
            cold, self._cold = self._cold, 0
            await asyncio.sleep(cold)


class _ColdPipeline:
    def __init__(self, owner: ColdRedis, inner):
        self._owner, self._inner = owner, inner

    def __getattr__(self, name):
        return getattr(self._inner, name)

    async def __aenter__(self):
        await self._inner.__aenter__()
        return self

    async def __aexit__(self, *exc):
        return await self._inner.__aexit__(*exc)

    async def execute(self, *args, **kwargs):
        await self._owner._warm_up_once()
        return await self._inner.execute(*args, **kwargs)


async def _owner_setup(redis, publish, monkeypatch, modules, timeout_ms="50"):
    monkeypatch.setenv("HORKOS_CHECK_TIMEOUT_MS", timeout_ms)
    monkeypatch.setattr(pipeline, "PIPELINE", modules)
    await publish([OWNER_RULE], company="acme", mode="block")
    await redis.hset(keys.owner("order", "o-1"), mapping={"company": "acme", "owner": OWNER_TOKEN_USER})


async def test_owner_is_served_on_first_request_after_cold_start(redis, keypair, token, publish, monkeypatch):
    await _owner_setup(redis, publish, monkeypatch, [revocation, role, ownership])
    calls = []

    def upstream_ok(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        return httpx.Response(200, json={"id": "o-1"})

    upstream = httpx.AsyncClient(transport=httpx.MockTransport(upstream_ok), base_url="http://demo_api")
    app = gateway_app(redis=ColdRedis(redis, cold_seconds=0.15), upstream=upstream,
                      public_key=keypair[1], hmac_key=b"k" * 32)
    headers = {"Authorization": f"Bearer {token(user=OWNER_TOKEN_USER)}"}
    async with app.router.lifespan_context(app):     # startup warm-up runs here, as under uvicorn
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as c:
            first = await c.get("/orders/o-1", headers=headers)
            second = await c.get("/orders/o-1", headers=headers)
    await upstream.aclose()
    assert first.status_code == 200, f"owner refused by a cold connection: {first.status_code} {first.text}"
    assert "CHECK_FAILED" not in first.text
    assert second.status_code == 200
    assert calls == ["/orders/o-1", "/orders/o-1"], "the owner's requests must reach the API"


async def test_hung_check_still_fails_closed_within_the_timeout(redis, keypair, token, publish, monkeypatch):
    async def check(ctx):                   # never finishes in time
        await asyncio.sleep(5)

    hung = SimpleNamespace(check=check, __name__="hung_check")
    await _owner_setup(redis, publish, monkeypatch, [hung])
    calls = []

    def upstream_ok(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        return httpx.Response(200, json={"id": "o-1"})

    upstream = httpx.AsyncClient(transport=httpx.MockTransport(upstream_ok), base_url="http://demo_api")
    app = gateway_app(redis=redis, upstream=upstream, public_key=keypair[1], hmac_key=b"k" * 32)
    headers = {"Authorization": f"Bearer {token(user=OWNER_TOKEN_USER)}"}
    started = time.perf_counter()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as c:
        r = await c.get("/orders/o-1", headers=headers)
    elapsed = time.perf_counter() - started
    await upstream.aclose()
    assert r.status_code == 503 and r.json()["error"] == "unavailable"
    assert calls == [], "a request whose check hung must not be forwarded"
    assert elapsed < 2.0, "the check timeout must still apply to a check that really hangs"
