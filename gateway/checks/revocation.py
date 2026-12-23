"""Revoked sessions/tokens and locked users. Manual revocations apply in both modes."""
from common import keys
from common.reasons import Reason
from gateway.context import Ctx, Result


async def check(ctx: Ctx) -> Result:
    c = ctx.claims
    if c is None:
        return Result.ok()
    if await ctx.redis.exists(keys.revoked(c.company, c.sid), keys.revoked(c.company, c.jti)):
        return Result.block(Reason.SESSION_REVOKED, 401, always=True)
    if await ctx.redis.exists(keys.lock(c.company, c.sub)):
        return Result.block(Reason.USER_LOCKED, 403, always=True)
    return Result.ok()
