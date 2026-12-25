"""Revoked sessions/tokens and locked users. Manual revocations apply in both modes.

Ready gate: a verified token on a non-public route, unknown routes included, is refused (503) until the company's
durable state is rebuilt into Redis (gateway/rebuild.py). This check runs first, so no other check writes state for it.
"""
from common import keys
from common.events import session_ref
from common.reasons import Reason
from gateway import rebuild
from gateway.context import Ctx, Result


async def check(ctx: Ctx) -> Result:
    c = ctx.claims
    if c is None:
        return Result.ok()
    if not (ctx.rule and ctx.rule.public) and not await rebuild.ready(ctx.redis, c.company):
        return Result.block(Reason.CHECK_FAILED, 503, always=True)
    if await ctx.redis.exists(keys.revoked(c.company, c.sid), keys.revoked(c.company, c.jti),
                              keys.revoked(c.company, session_ref(c.sid))):
        return Result.block(Reason.SESSION_REVOKED, 401, always=True)
    if await ctx.redis.exists(keys.lock(c.company, c.sub)):
        return Result.block(Reason.USER_LOCKED, 403, always=True)
    return Result.ok()
