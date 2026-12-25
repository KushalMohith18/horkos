"""Coupon replay (FR-10). PostgreSQL decides: one claim per user and code (claims table).

check: flow "coupon": claim the coupon in PostgreSQL; a settled or in-flight claim is COUPON_REUSED (both modes, FR-15).
after: 2xx settles the claim; not_forwarded or 4xx releases it, only if this request made it; unknown or 5xx holds it.
A PostgreSQL error raises, so the pipeline fails closed.
"""
from common.reasons import Reason
from gateway import rebuild
from gateway.context import Ctx, Result, Upstream

KIND = "coupon"
BUDGET = rebuild.CLAIM_BUDGET


async def check(ctx: Ctx) -> Result:
    if not ctx.rule or ctx.rule.flow != "coupon":
        return Result.ok()
    code = ctx.json.get("code") if isinstance(ctx.json, dict) else None
    if not isinstance(code, str) or not code:
        return Result.ok()          # nothing to claim; the backend rejects the request
    ref = rebuild.coupon_reference(ctx.claims.sub, code.upper())
    owned = await rebuild.claim(ctx.claims.company, KIND, ref)
    ctx.state["coupon"] = {"ref": ref, "owned": owned}
    if owned:
        ctx.snapshot.claim_kind, ctx.snapshot.claim_reference = KIND, ref
    return Result.ok() if owned else Result.block(Reason.COUPON_REUSED, 403, always=True)


async def after(ctx: Ctx, up: Upstream) -> Result | None:
    state = ctx.state.get("coupon")
    if not state or not state["owned"]:
        return None
    if up.outcome == "not_forwarded" or (up.outcome == "response" and 400 <= (up.status or 0) < 500):
        await rebuild.release(ctx.claims.company, KIND, state["ref"])
    elif up.outcome == "response" and 200 <= (up.status or 0) < 300:
        await rebuild.settle(ctx.claims.company, KIND, state["ref"])
    return None
