"""Coupon replay (FR-10).

check: flow "coupon": SET NX keys.coupon(company, code, user) = "reserved"; an existing key is COUPON_REUSED.
after: 2xx commits; the reservation is released only on not_forwarded or 4xx, only by the request that made it, and
only while no other request (alert mode forwards duplicates) has committed it.
"""
from common import keys
from common.reasons import Reason
from gateway.context import Ctx, Result, Upstream

RELEASE_LUA = """
if redis.call('GET', KEYS[1]) == 'reserved' then return redis.call('DEL', KEYS[1]) end
return 0
"""


async def check(ctx: Ctx) -> Result:
    if not ctx.rule or ctx.rule.flow != "coupon":
        return Result.ok()
    code = ctx.json.get("code") if isinstance(ctx.json, dict) else None
    if not isinstance(code, str) or not code:
        return Result.ok()          # nothing to reserve; the backend rejects the request
    key = keys.coupon(ctx.company, code.upper(), ctx.claims.sub)
    owned = bool(await ctx.redis.set(key, "reserved", nx=True))
    ctx.state["coupon"] = {"key": key, "owned": owned}
    return Result.ok() if owned else Result.block(Reason.COUPON_REUSED, 403)


async def after(ctx: Ctx, up: Upstream) -> Result | None:
    state = ctx.state.get("coupon")
    if not state:
        return None
    if up.outcome == "not_forwarded" or (up.outcome == "response" and 400 <= (up.status or 0) < 500):
        if state["owned"]:
            await ctx.redis.eval(RELEASE_LUA, 1, state["key"])
    elif up.outcome == "response" and 200 <= (up.status or 0) < 300:
        await ctx.redis.set(state["key"], "committed")
    return None
