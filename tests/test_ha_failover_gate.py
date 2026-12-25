"""Failover gate (#34): a protected request is refused until the company's ready marker holds the current Redis run_id.

After a Redis primary change the marker from the old run no longer matches, so nothing is served from a half-filled
Redis. In process with fakeredis and a counting fake upstream; no Docker. Live failover is tested by QA.
"""
import httpx
import pytest

from gateway import rebuild
from gateway.app import create_app
from tests.test_gateway_failclosed import CART, HMAC, auth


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


async def test_stale_marker_after_redis_change_refuses_protected_request(gw, redis, token, publish, hits, monkeypatch):
    monkeypatch.setattr(rebuild, "REBUILD_WAIT", 0)
    await publish([CART], company="acme")
    await redis.set(rebuild.ready_key("acme"), "run-of-the-old-primary")   # the promoted replica has another run_id

    response = await gw.get("/cart", headers=auth(token, company="acme"))

    assert response.status_code == 503
    assert hits == [], "the backend must not be reached while the marker is stale"


async def test_current_marker_serves_protected_request(gw, redis, token, publish, hits):
    await publish([CART], company="acme")
    await redis.set(rebuild.ready_key("acme"), await rebuild.run_id(redis))

    response = await gw.get("/cart", headers=auth(token, company="acme"))

    assert response.status_code == 200
    assert hits == ["/cart"]
