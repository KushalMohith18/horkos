"""#246 (PR for #205): ready() reads the Redis run_id and the company ready marker together. The fail-closed rules must hold.

In process with fakeredis, no Docker. These pin the three refusals the PR must keep: an unreadable run_id refuses with
no rebuild, a marker read error raises, and a missing or stale marker refuses and starts one rebuild.
"""
import asyncio

import fakeredis
import pytest

from gateway import rebuild


class _MarkerErrorRedis:
    """run_id reads fine; the ready-marker GET fails."""

    def __init__(self):
        self._inner = fakeredis.FakeAsyncRedis(decode_responses=True)

    async def info(self, *args):
        return await self._inner.info(*args)

    async def get(self, key):
        raise ConnectionError("marker read failed")


class _UnreadableRedis:
    async def info(self, *args):
        raise ConnectionError("INFO is not allowed for this user")

    async def get(self, key):
        raise ConnectionError("marker read failed")


@pytest.fixture(autouse=True)
def _no_inflight():
    rebuild._inflight.clear()
    yield
    rebuild._inflight.clear()


async def test_marker_read_error_raises_and_does_not_serve(fake_pg):
    # Proves: when the marker cannot be read, ready() raises instead of returning True. Nothing is served unchecked.
    with pytest.raises(ConnectionError):
        await rebuild.ready(_MarkerErrorRedis(), "acme")
    assert rebuild._inflight == set()


async def test_unreadable_run_id_refuses_even_when_marker_read_fails(fake_pg):
    # Proves: with no run_id the marker cannot be checked, so the answer is refuse (False), not a raise, and no rebuild.
    assert await rebuild.ready(_UnreadableRedis(), "acme") is False
    assert rebuild._inflight == set()


async def test_missing_marker_refuses_and_starts_one_rebuild(fake_pg, monkeypatch):
    # Proves: no marker yet means 503 now and exactly one background rebuild for the company.
    started, real, gate = [], rebuild._rebuild, asyncio.Event()

    async def counting(redis, company, run_id):
        started.append(redis)
        await gate.wait()                                         # held open, so the second request meets it in flight
        await real(redis, company, run_id)

    monkeypatch.setattr(rebuild, "_rebuild", counting)
    redis = fakeredis.FakeAsyncRedis(decode_responses=True)
    assert await rebuild.ready(redis, "co-missing-246") is False
    assert rebuild._inflight == {"co-missing-246"}
    assert await rebuild.ready(redis, "co-missing-246") is False           # a second request does not start another rebuild
    gate.set()
    for _ in range(1000):                                         # wait for this rebuild only, not via ready() again
        if "co-missing-246" not in rebuild._inflight:
            break
        await asyncio.sleep(0.01)
    assert sum(r is redis for r in started) == 1


async def test_stale_marker_from_an_earlier_run_refuses(fake_pg):
    # Proves: a marker that holds an earlier Redis run_id is not trusted: refuse and rebuild.
    redis = fakeredis.FakeAsyncRedis(decode_responses=True)
    await redis.set(rebuild.ready_key("acme"), "an-earlier-run-id")
    assert await rebuild.ready(redis, "acme") is False
    assert rebuild._inflight == {"acme"}
    await rebuild.wait_ready(redis, "acme")
