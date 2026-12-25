"""Revoked sessions/tokens and locked users. Manual revocations apply in both modes.

Ready gate: a verified token on a non-public route, unknown routes included, is refused (503) unless the company's
durable state is rebuilt into Redis (gateway/rebuild.py). The gateway first waits up to REBUILD_WAIT for that rebuild
(rebuild.wait_ready); this check still decides after the wait, so a rebuild not done in time is refused. This check
runs first, so no other check writes state for it.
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
    async with ctx.redis.pipeline(transaction=False) as p:      # one round trip for both lookups
        p.exists(keys.revoked(c.company, c.sid), keys.revoked(c.company, c.jti),
                 keys.revoked(c.company, session_ref(c.sid)))
        p.exists(keys.lock(c.company, c.sub))
        revoked, locked = await p.execute()
    if revoked:
        return Result.block(Reason.SESSION_REVOKED, 401, always=True)
    if locked:
        return Result.block(Reason.USER_LOCKED, 403, always=True)
    return Result.ok()
