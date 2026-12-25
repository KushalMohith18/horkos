"""#205 success criteria (NFR-01): the gateway adds 20 ms or less at the 99th percentile on a protected request.

In process with fakeredis, no Docker. The real measurement is the compose run in traffic/latency.py; these tests
guard the two things that made the median roughly double on main: per-request Redis work and per-request connection
setup. The added time is the gateway's total minus the time the demo API spent inside the same request.
"""
import statistics
import time

import httpx

from common import keys
from common.rules import Rule
from demo_api.app import create_app as demo_app
from gateway.app import REDIS_WARM_CONNECTIONS, create_app as gateway_app

HMAC_KEY = b"h" * 32
# The per-user limit is raised only for these tests so the 210 requests are not answered 429. The latency run keeps
# the stack's real limit (see traffic/latency.py).
ME = Rule(operation="GET /me", method="GET", path="/me", public=False, roles=["customer"], sensitivity="normal",
          approved=True, rate_limit_per_min=100_000)
WARM_UP = 10
MEASURED = 200
P99_BUDGET_MS = 20.0
# Redis calls per warm protected GET /me after the #205 fix (24 before; incl. one INFO per request). A higher count needs a reason.
REDIS_CALLS_CEILING = 20


class CountingRedis:
    """Delegates everything to the fake client and records each command and pipeline execution."""

    def __init__(self, inner):
        self._inner = inner
        self.calls: list[str] = []

    def __getattr__(self, name):
        attr = getattr(self._inner, name)
        if not callable(attr):
            return attr

        def counted(*args, **kwargs):
            self.calls.append(name)
            return attr(*args, **kwargs)
        return counted

    def pipeline(self, **kwargs):
        self.calls.append("pipeline")
        return _CountingPipeline(self, self._inner.pipeline(**kwargs))


class _CountingPipeline:
    def __init__(self, owner: CountingRedis, inner):
        self._owner, self._inner = owner, inner

    def __getattr__(self, name):
        return getattr(self._inner, name)

    async def __aenter__(self):
        await self._inner.__aenter__()
        return self

    async def __aexit__(self, *exc):
        return await self._inner.__aexit__(*exc)

    async def execute(self, *args, **kwargs):
        self._owner.calls.append("pipeline.execute")
        return await self._inner.execute(*args, **kwargs)


async def _publish_me(redis, publish):
    await publish([ME], company="acme", mode="block")
    await redis.hset(keys.owner("order", "o-1"), mapping={"company": "acme", "owner": "u-acme-c1"})


def _stack(redis, keypair, timed_upstream_seconds: list[float], upstream_app=None):
    """Gateway in front of the demo API. The demo API's own time per request is recorded in timed_upstream_seconds."""
    backend = upstream_app or demo_app(public_key=keypair[1], hmac_key=HMAC_KEY)

    async def timed(scope, receive, send):
        start = time.perf_counter()
        try:
            await backend(scope, receive, send)
        finally:
            timed_upstream_seconds.append(time.perf_counter() - start)

    upstream = httpx.AsyncClient(transport=httpx.ASGITransport(app=timed), base_url="http://demo_api")
    app = gateway_app(redis=redis, upstream=upstream, public_key=keypair[1], hmac_key=HMAC_KEY)
    return app, upstream


async def test_protected_get_me_added_overhead_p99_within_20_ms(redis, keypair, token, publish, monkeypatch):
    monkeypatch.setenv("HORKOS_CHECK_TIMEOUT_MS", "2000")
    await _publish_me(redis, publish)
    upstream_seconds: list[float] = []
    app, upstream = _stack(redis, keypair, upstream_seconds)
    headers = {"Authorization": f"Bearer {token(user='u-acme-c1')}"}
    added_ms, statuses = [], []
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as c:
            for i in range(WARM_UP + MEASURED):
                upstream_seconds.clear()
                start = time.perf_counter()
                response = await c.get("/me", headers=headers)
                total = time.perf_counter() - start
                statuses.append(response.status_code)
                if i >= WARM_UP:
                    added_ms.append((total - sum(upstream_seconds)) * 1000)
    await upstream.aclose()
    assert set(statuses) == {200}, "the overhead must be measured on requests the gateway allows"
    p99 = statistics.quantiles(added_ms, n=100)[98]
    assert p99 <= P99_BUDGET_MS, f"added p99 {p99:.2f} ms is above the {P99_BUDGET_MS} ms budget (NFR-01)"


async def test_protected_request_redis_work_is_bounded_and_does_not_grow(redis, keypair, token, publish, monkeypatch):
    monkeypatch.setenv("HORKOS_CHECK_TIMEOUT_MS", "2000")
    await _publish_me(redis, publish)
    counting = CountingRedis(redis)
    app, upstream = _stack(counting, keypair, [])
    headers = {"Authorization": f"Bearer {token(user='u-acme-c1')}"}
    per_request = []
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as c:
            for _ in range(5):
                counting.calls.clear()
                assert (await c.get("/me", headers=headers)).status_code == 200
                per_request.append(list(counting.calls))
    await upstream.aclose()
    assert per_request[1:] == [per_request[1]] * 4, "Redis work per request must not grow or vary once warm"
    assert len(per_request[1]) <= REDIS_CALLS_CEILING, f"too many Redis calls per protected request: {per_request[1]}"
    assert not {"ping", "aclose", "connection", "close"} & set(per_request[1]), \
        "no connection setup or teardown may happen on the request path"


async def test_connection_warm_up_runs_once_at_startup(redis, keypair, token, publish, monkeypatch):
    monkeypatch.setenv("HORKOS_CHECK_TIMEOUT_MS", "2000")
    await _publish_me(redis, publish)
    counting = CountingRedis(redis)
    app, upstream = _stack(counting, keypair, [])
    headers = {"Authorization": f"Bearer {token(user='u-acme-c1')}"}
    async with app.router.lifespan_context(app):
        pings_at_startup = counting.calls.count("ping")
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as c:
            for _ in range(5):
                assert (await c.get("/me", headers=headers)).status_code == 200
        pings_after_requests = counting.calls.count("ping")
    await upstream.aclose()
    assert pings_at_startup == REDIS_WARM_CONNECTIONS
    assert pings_after_requests == pings_at_startup, "requests must reuse the warm pool, not reconnect"
