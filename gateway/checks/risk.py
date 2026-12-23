"""Adaptive rate limit and automatic revocation (FR-14, FR-15). TODO (currently no limit).

check: token bucket on keys.rate using rule.rate_limit_per_min, halved or quartered by keys.risk
  (RATE_LIMITED, 429).
after: read ctx.decision / ctx.severity; 3 high denials in 10 min revoke sid and jti; 2 revocations
  in 1 hour lock the user 15 min. In alert mode write under keys.shadow.
"""
from gateway.context import Ctx, Result, Upstream


async def check(ctx: Ctx) -> Result:
    return Result.ok()


async def after(ctx: Ctx, up: Upstream) -> Result | None:
    return None
