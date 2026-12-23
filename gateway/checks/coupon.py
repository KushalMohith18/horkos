"""Coupon replay (FR-10). TODO.

check: flow "coupon": SET NX keys.coupon(company, code, user) = "reserved" (COUPON_REUSED).
after: 2xx commit; release only on "not_forwarded" or a 4xx; hold on unknown or 5xx.
"""
from gateway.context import Ctx, Result, Upstream


async def check(ctx: Ctx) -> Result:
    if not ctx.rule or ctx.rule.flow != "coupon":
        return Result.ok()
    raise NotImplementedError


async def after(ctx: Ctx, up: Upstream) -> Result | None:
    return None
