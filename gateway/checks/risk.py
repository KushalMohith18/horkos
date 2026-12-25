"""Adaptive rate limit and automatic revocation (FR-14, FR-15).

check: token bucket per user and operation. Capacity and refill are rule.rate_limit_per_min times
  HORKOS_RATE_SCALE, halved when the user has 1 recent high denial and quartered at 2 or more (RATE_LIMITED, 429).
after: a high-severity denial raises the user's risk counter (10 min). From the 3rd on, the current session is
  revoked (30 min). The 2nd revocation within an hour locks the user for 15 min.
Alert mode: every read and write goes to the shadow keys, and a limit hit only becomes would_block.
"""
import time

from common import config, keys
from common.events import session_ref
from common.reasons import Reason
from gateway import rebuild
from gateway.context import Ctx, Result, Upstream

STATE = __name__
DEFAULT_LIMIT = 120
RISK_WINDOW = 600
REVOKE_AFTER = 3          # high denials in the window
REVOKE_TTL = keys.REVOKE_TTL
LOCK_AFTER = keys.LOCK_AFTER            # revocations in the hour
LOCK_TTL = keys.LOCK_TTL
REVOCATION_COUNT_TTL = keys.REVOCATION_COUNT_TTL

# KEYS[1] bucket hash, KEYS[2] risk counter. ARGV[1] base limit per minute, ARGV[2] now in ms.
BUCKET = """
local base = tonumber(ARGV[1])
local now = tonumber(ARGV[2])
local risk = tonumber(redis.call('GET', KEYS[2]) or '0')
local factor = 1
if risk == 1 then factor = 0.5 elseif risk >= 2 then factor = 0.25 end
local cap = math.max(1, math.floor(base * factor))
local st = redis.call('HMGET', KEYS[1], 'tokens', 'ts')
local tokens = tonumber(st[1]) or cap
local ts = tonumber(st[2]) or now
tokens = math.min(cap, tokens + math.max(0, now - ts) * cap / 60000)
local allowed = 0
if tokens >= 1 then
  allowed = 1
  tokens = tokens - 1
end
redis.call('HSET', KEYS[1], 'tokens', tostring(tokens), 'ts', tostring(now))
redis.call('PEXPIRE', KEYS[1], 60000)
return allowed
"""

# Increment a counter and start its window on the first hit only.
INCR_WINDOW = """
local n = redis.call('INCR', KEYS[1])
if n == 1 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end
return n
"""


def _scoped(ctx: Ctx, key: str) -> str:
    return keys.shadow(key) if ctx.mode == "alert" else key


async def check(ctx: Ctx) -> Result:
    c = ctx.claims
    if c is None:
        return Result.ok()
    base = (ctx.rule.rate_limit_per_min if ctx.rule else DEFAULT_LIMIT) * float(config.env("HORKOS_RATE_SCALE", "1"))
    operation = ctx.rule.operation if ctx.rule else "UNKNOWN"
    allowed = await ctx.redis.eval(
        BUCKET, 2, _scoped(ctx, keys.rate(c.company, c.sub, operation)), _scoped(ctx, keys.risk(c.company, c.sub)),
        str(base), str(int(time.time() * 1000)))
    if int(allowed) != 1:
        return Result.block(Reason.RATE_LIMITED, 429)
    return Result.ok()


async def after(ctx: Ctx, up: Upstream) -> Result | None:
    c = ctx.claims
    if c is None or ctx.severity != "high" or ctx.decision not in ("block", "would_block"):
        return None
    state = ctx.state.setdefault(STATE, {})
    if state.get("counted"):                    # one request, one count
        return None
    state["counted"] = True

    r = ctx.redis
    denials = await r.eval(INCR_WINDOW, 1, _scoped(ctx, keys.risk(c.company, c.sub)), RISK_WINDOW)
    if int(denials) < REVOKE_AFTER:
        return None

    ref = session_ref(c.sid)
    newly = await r.set(_scoped(ctx, keys.revoked(c.company, ref)), "1", ex=REVOKE_TTL, nx=True)
    if ctx.mode == "block":
        ctx.decision = "revoke"
    if not newly:                               # parallel denials from one session are one revocation
        return None
    revocations = await r.eval(INCR_WINDOW, 1, _scoped(ctx, keys.revocations(c.company, c.sub)),
                               REVOCATION_COUNT_TTL)
    locked = int(revocations) >= LOCK_AFTER
    if locked:
        await r.set(_scoped(ctx, keys.lock(c.company, c.sub)), "1", ex=LOCK_TTL)
    # Redis is enforced first, so a PostgreSQL failure cannot skip the lock. The durable copy follows (rebuild.py).
    if ctx.mode == "block":
        try:
            await rebuild.record_revocation(c.company, ref, c.sub, REVOKE_TTL)
        finally:
            if locked:
                await rebuild.record_lock(c.company, c.sub, LOCK_TTL)
    return None
