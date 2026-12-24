"""Device and location signals (gateway/checks/signals.py, ticket #59), in process with fakeredis.

Assumed contract (no written contract exists yet, confirm with the lead before merge):
- Consent is the company settings hash field `device_signals` == "1" (keys.settings(company)).
- The check is advisory: it never returns action "block" and never raises out of check()/after().
- Raw client IP and raw User-Agent are never stored; every stored key has an expiry.
Skipped until gateway/checks/signals.py exists.
"""
import time

import pytest

from common import keys
from common.rules import Rule
from gateway.context import Ctx, Upstream, Claims

signals = pytest.importorskip("gateway.checks.signals")

RAW_IP = "203.0.113.77"
RAW_UA = "Mozilla/5.0 (X11; Linux x86_64) TestAgent/9.9"
ME = Rule(operation="GET /me", method="GET", path="/me", roles=["customer"], sensitivity="normal", approved=True)


async def set_consent(redis, company, on=True):
    await redis.hset(keys.settings(company), mapping={"device_signals": "1" if on else "0"})


def make_ctx(redis, rule=ME, company="acme"):
    claims = Claims(sub="u-acme-c1", company=company, role="customer", sid="s1", jti="j1",
                    exp=int(time.time()) + 600)
    return Ctx(request_id="r1", method="GET", path="/me", query={}, headers={"user-agent": RAW_UA},
               body=b"", json=None, client_ip=RAW_IP, redis=redis, rule=rule, claims=claims, company=company)


async def run_check(redis, ctx=None):
    """Runs the check and returns only what it wrote: (key, value, ttl) for keys that were not there before."""
    before = set(await redis.keys("*"))
    result = await signals.check(ctx or make_ctx(redis))
    return result, await stored(redis, skip=before)


async def stored(redis, skip=frozenset()):
    """(key, value, ttl) for every key not in skip."""
    out = []
    for key in set(await redis.keys("*")) - set(skip):
        kind = await redis.type(key)
        if kind == "string":
            value = await redis.get(key)
        elif kind == "hash":
            value = repr(await redis.hgetall(key))
        elif kind == "list":
            value = repr(await redis.lrange(key, 0, -1))
        elif kind == "set":
            value = repr(await redis.smembers(key))
        elif kind == "zset":
            value = repr(await redis.zrange(key, 0, -1))
        elif kind == "stream":
            value = repr(await redis.xrange(key))
        else:
            value = ""
        out.append((key, str(value), await redis.ttl(key)))
    return out


async def test_no_consent_stores_nothing(redis):
    await set_consent(redis, "acme", on=False)
    result, written = await run_check(redis)
    assert result.action == "allow"
    assert written == []


async def test_missing_consent_stores_nothing(redis):
    result, written = await run_check(redis)
    assert result.action == "allow"
    assert written == []


async def test_consent_stores_no_raw_ip_or_user_agent(redis):
    await set_consent(redis, "acme")
    _, entries = await run_check(redis)
    assert entries, "consent given: the check should record a coarse or hashed signal"
    for key, value, _ in entries:
        assert RAW_IP not in key and RAW_IP not in value
        assert RAW_UA not in key and RAW_UA not in value


async def test_consent_stored_keys_all_expire(redis):
    await set_consent(redis, "acme")
    _, entries = await run_check(redis)
    assert entries
    for key, _, ttl in entries:
        assert ttl > 0, f"{key} has no expiry; retention must be limited"


async def test_check_never_blocks_even_when_a_store_fails(redis):
    await set_consent(redis, "acme")

    class Broken:
        def __getattr__(self, name):
            raise ConnectionError("redis down")

    ctx = make_ctx(redis)
    ctx.redis = Broken()
    try:
        result = await signals.check(ctx)
    except Exception:
        pytest.fail("signals.check must not raise into the pipeline on a store error")
    assert result is None or result.action != "block"


async def test_check_never_blocks_for_unknown_route_or_anonymous(redis):
    await set_consent(redis, "acme")
    anonymous = make_ctx(redis, rule=None)
    anonymous.claims = None
    for ctx in (make_ctx(redis, rule=None), anonymous):
        result = await signals.check(ctx)
        assert result is None or result.action != "block"


async def test_after_never_blocks(redis):
    await set_consent(redis, "acme")
    ctx = make_ctx(redis)
    for up in (Upstream("response", 200, {}), Upstream("response", 500, {}), Upstream("unknown")):
        result = await signals.after(ctx, up) if hasattr(signals, "after") else None
        assert result is None or result.action != "block"


async def test_pipeline_status_unchanged_with_consent(client, publish, token, redis):
    await publish([ME], company="acme", mode="block")
    headers = {"Authorization": f"Bearer {token()}", "User-Agent": RAW_UA}
    await set_consent(redis, "acme", on=False)
    without = (await client.get("/me", headers=headers)).status_code
    await set_consent(redis, "acme", on=True)
    with_consent = (await client.get("/me", headers=headers)).status_code
    assert without == 200
    assert with_consent == without
