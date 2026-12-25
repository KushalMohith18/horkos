"""Device and location signals (gateway/checks/signals.py, ticket #59), in process with fakeredis.

Assumed contract (no written contract exists yet, confirm with the lead before merge):
- Consent is the company settings hash field `device_signals` == "1" (keys.settings(company)).
- The check is advisory: it never returns action "block" and never raises out of check()/after().
- Raw client IP and raw User-Agent are never stored; every stored key has an expiry.
Skipped until gateway/checks/signals.py exists.
"""
import asyncio
import json
import time
import uuid

import httpx
import jwt
import pytest

from common import config, keys
from common.reasons import MESSAGES
from demo_api.app import create_app as demo_app
from common.rules import Rule
from gateway import rebuild
from gateway.app import create_app as gateway_app
from gateway.context import Ctx, Upstream, Claims

signals = pytest.importorskip("gateway.checks.signals")

RAW_IP = "203.0.113.77"
RAW_UA = "Mozilla/5.0 (X11; Linux x86_64) TestAgent/9.9"
ME = Rule(operation="GET /me", method="GET", path="/me", roles=["customer"], sensitivity="normal", approved=True)


@pytest.fixture(autouse=True)
def signals_secret(tmp_path, monkeypatch):
    # The check reads its per-deployment signals_hmac secret; without it the advisory is skipped and nothing is stored.
    (tmp_path / "signals_hmac").write_bytes(uuid.uuid4().hex.encode())
    monkeypatch.setenv("HORKOS_SECRETS_DIR", str(tmp_path))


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


async def test_pipeline_status_unchanged_with_consent(client, publish, token, redis):
    await publish([ME], company="acme", mode="block")
    headers = {"Authorization": f"Bearer {token()}", "User-Agent": RAW_UA}
    await set_consent(redis, "acme", on=False)
    without = (await client.get("/me", headers=headers)).status_code
    await set_consent(redis, "acme", on=True)
    with_consent = (await client.get("/me", headers=headers)).status_code
    assert without == 200
    assert with_consent == without


# --- Ticket #59 success criteria and lead requirements (device/network flag, retention TTL, reason code,
# --- tenant scope, advisory wiring). Assumes the fields and key layout in the ticket and gateway module docstring.

DAY = 86400


def _sig_entries(entries):
    return [e for e in entries if ":sig:" in e[0]]


async def test_same_device_and_network_gives_no_flag(redis):
    await set_consent(redis, "acme")
    await signals.check(make_ctx(redis))
    result = await signals.check(make_ctx(redis))
    assert result.action == "allow"


async def test_changed_device_gives_flag_with_reason_code(redis):
    await set_consent(redis, "acme")
    await signals.check(make_ctx(redis))
    ctx = make_ctx(redis)
    ctx.headers = {"user-agent": "OtherBrowser/2.0"}
    result = await signals.check(ctx)
    assert result.action == "flag"
    assert result.reasons, "a flag must carry a reason code"
    assert all(r in MESSAGES for r in result.reasons), "reason code must be a known code in common/reasons.py"


async def test_changed_network_gives_flag(redis):
    await set_consent(redis, "acme")
    await signals.check(make_ctx(redis))
    ctx = make_ctx(redis)
    ctx.client_ip = "198.51.100.9"  # different IPv4 /16
    result = await signals.check(ctx)
    assert result.action == "flag"


async def test_same_network_range_is_not_a_flag(redis):
    await set_consent(redis, "acme")
    await signals.check(make_ctx(redis))
    ctx = make_ctx(redis)
    ctx.client_ip = "203.0.99.1"  # same IPv4 /16 as RAW_IP: coarse network unchanged
    result = await signals.check(ctx)
    assert result.action == "allow"


async def test_history_is_per_user(redis):
    await set_consent(redis, "acme")
    await signals.check(make_ctx(redis))
    other = make_ctx(redis)
    other.claims.sub = "u-acme-c2"
    other.headers = {"user-agent": "OtherBrowser/2.0"}
    result = await signals.check(other)
    assert result.action == "allow", "a first request for another user has no history to compare"


async def test_consent_must_be_exactly_one(redis):
    await redis.hset(keys.settings("acme"), mapping={"device_signals": "true"})
    _, written = await run_check(redis)
    assert written == [], "only the exact value '1' records consent; anything else fails closed"


async def test_other_company_consent_does_not_leak(redis):
    await set_consent(redis, "acme")
    _, written = await run_check(redis, ctx=make_ctx(redis, company="globex"))
    assert written == [], "consent of one company must not record data for another"


async def test_stored_key_is_company_and_user_scoped(redis):
    await set_consent(redis, "acme")
    _, entries = await run_check(redis)
    assert "h:acme:sig:u-acme-c1" in [key for key, _, _ in entries]


async def test_default_retention_is_seven_days(redis):
    await set_consent(redis, "acme")
    _, entries = await run_check(redis)
    sig = _sig_entries(entries)
    assert sig
    for _, _, ttl in sig:
        assert 7 * DAY - 5 <= ttl <= 7 * DAY


async def test_key_ttl_equals_signals_retention_days(redis):
    await redis.hset(keys.settings("acme"), mapping={"device_signals": "1", "signals_retention_days": "2"})
    _, entries = await run_check(redis)
    sig = _sig_entries(entries)
    assert sig
    for _, _, ttl in sig:
        assert 2 * DAY - 5 <= ttl <= 2 * DAY


async def test_store_error_logs_no_raw_ip_or_user_agent(redis, caplog):
    await set_consent(redis, "acme")

    class Broken:
        def __getattr__(self, name):
            raise ConnectionError("redis down")

    ctx = make_ctx(redis)
    ctx.redis = Broken()
    with caplog.at_level("DEBUG"):
        await signals.check(ctx)
    assert RAW_IP not in caplog.text and RAW_UA not in caplog.text


async def test_slow_signals_check_never_blocks_the_request(redis, keypair, monkeypatch):
    # Own app instance with a 50 ms check timeout, so the pipeline cancels the slow check.
    monkeypatch.setenv("HORKOS_CHECK_TIMEOUT_MS", "50")
    hmac_key = uuid.uuid4().hex.encode()
    called = []

    async def slow(ctx):
        called.append(True)
        await asyncio.sleep(5)

    monkeypatch.setattr(signals, "check", slow)
    backend = demo_app(public_key=keypair[1], hmac_key=hmac_key)
    upstream = httpx.AsyncClient(transport=httpx.ASGITransport(app=backend), base_url="http://demo_api")
    app = gateway_app(redis=redis, upstream=upstream, public_key=keypair[1], hmac_key=hmac_key)
    await set_consent(redis, "acme")
    await redis.hset(keys.settings("acme"), mapping={"mode": "block"})
    await redis.set(rebuild.ready_key("acme"), await rebuild.run_id(redis))   # the durable-state rebuild marker (#32)
    data = json.dumps([ME.model_dump()])
    await redis.set(keys.rules("acme"), data)
    await redis.set(keys.routes(), data)
    await redis.incr(keys.routes_version())
    now = int(time.time())
    claims = {"iss": config.ISSUER, "aud": config.AUDIENCE, "iat": now, "exp": now + 600, "sub": "u-acme-c1",
              "company": "acme", "role": "customer", "sid": "s-slow", "jti": "j-slow"}
    token = jwt.encode(claims, keypair[0], algorithm=config.JWT_ALG)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as c:
        r = await c.get("/me", headers={"Authorization": f"Bearer {token}"})
    await upstream.aclose()
    assert called, "the signals check must be wired into the pipeline"
    assert r.status_code == 200, "a timed-out advisory check must not block (no 503)"


async def test_consent_withdrawn_mid_request_leaves_no_signal_key(redis, monkeypatch):
    # Consent is withdrawn after the check read it (what PUT /settings/signals does) and before it writes.
    await set_consent(redis, "acme")
    withdrawn = []

    async def withdraw():
        withdrawn.append(True)
        await set_consent(redis, "acme", on=False)
        async for key in redis.scan_iter(match="h:acme:sig:*", count=500):
            await redis.delete(key)

    settings_key = keys.settings("acme")
    real_hgetall, real_pipeline = redis.hgetall, redis.pipeline

    async def read_then_withdraw(name, *args, **kwargs):
        value = await real_hgetall(name, *args, **kwargs)
        if name == settings_key and not withdrawn:
            await withdraw()
        return value

    def pipeline_then_withdraw(**kwargs):
        p = real_pipeline(**kwargs)
        p_hgetall = p.hgetall

        async def hgetall(name, *args, **kw):
            value = await p_hgetall(name, *args, **kw)
            if name == settings_key and not withdrawn:
                await withdraw()
            return value

        p.hgetall = hgetall
        return p

    monkeypatch.setattr(redis, "hgetall", read_then_withdraw)
    monkeypatch.setattr(redis, "pipeline", pipeline_then_withdraw)
    result = await signals.check(make_ctx(redis))
    assert withdrawn, "the withdrawal must have happened inside the check"
    assert result.action == "allow"
    assert await redis.keys("h:acme:sig:*") == [], "a write after withdrawal would recreate device data"
