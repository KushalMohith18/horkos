"""Ticket #59 live-check criteria that run in process (fakeredis, no Docker): the advisory signals check is wired into
the pipeline so that it never blocks, a timeout or an internal error passes, a changed device is only a flag, and
withdrawn consent stops new writes.
"""
import asyncio
import time

import pytest

from common import keys
from common.reasons import Reason
from common.rules import Rule
from gateway import pipeline
from gateway.context import Claims, Ctx

signals = pytest.importorskip("gateway.checks.signals")

RAW_IP = "203.0.113.77"
ME = Rule(operation="GET /me", method="GET", path="/me", roles=["customer"], sensitivity="normal", approved=True)


@pytest.fixture(autouse=True)
def signals_secret(tmp_path, monkeypatch):
    (tmp_path / "signals_hmac").write_bytes(b"qa59-live-check-secret")
    monkeypatch.setenv("HORKOS_SECRETS_DIR", str(tmp_path))


def _ctx(redis, ua="UA/1.0", mode="block"):
    claims = Claims(sub="u-acme-c1", company="acme", role="customer", sid="s1", jti="j1",
                    exp=int(time.time()) + 600)
    return Ctx(request_id="r1", method="GET", path="/me", query={}, headers={"user-agent": ua},
               body=b"", json=None, client_ip=RAW_IP, redis=redis, rule=ME, claims=claims,
               company="acme", mode=mode)


async def _consent(redis, on=True):
    await redis.hset(keys.settings("acme"), mapping={"device_signals": "1" if on else "0"})


# Criterion: requests are never blocked by this check (pipeline wiring, advisory).

async def test_slow_signals_check_times_out_and_does_not_block(redis, monkeypatch):
    async def slow(ctx):
        await asyncio.sleep(10)
    monkeypatch.setattr(signals, "check", slow)
    ctx = _ctx(redis)
    ran, blocked = await pipeline.run_checks(ctx, 0.05, [signals])
    assert blocked is None
    assert ctx.decision == "allow"


async def test_failing_signals_check_does_not_block(redis, monkeypatch):
    async def broken(ctx):
        raise ConnectionError("redis down")
    monkeypatch.setattr(signals, "check", broken)
    ctx = _ctx(redis)
    ran, blocked = await pipeline.run_checks(ctx, 1.0, [signals])
    assert blocked is None
    assert ctx.decision == "allow"


async def test_changed_device_is_flag_and_never_block_even_in_block_mode(redis):
    await _consent(redis)
    await pipeline.run_checks(_ctx(redis, ua="UA/1.0"), 1.0, [signals])
    ctx = _ctx(redis, ua="OtherBrowser/2.0", mode="block")
    ran, blocked = await pipeline.run_checks(ctx, 1.0, [signals])
    assert blocked is None
    assert ctx.decision == "flag"
    assert Reason.DEVICE_CHANGED in ctx.reasons


# Criterion: nothing collected without consent; withdrawn consent stops new writes.

async def test_withdrawn_consent_writes_nothing_new(redis):
    await _consent(redis)
    await signals.check(_ctx(redis, ua="UA/1.0"))
    before = await redis.hgetall(keys.signals("acme", "u-acme-c1"))
    await _consent(redis, on=False)
    result = await signals.check(_ctx(redis, ua="OtherBrowser/2.0"))
    assert result.action == "allow"
    assert before, "expected a stored record before withdrawal"
    assert await redis.exists(keys.signals("acme", "u-acme-c1")) == 0
