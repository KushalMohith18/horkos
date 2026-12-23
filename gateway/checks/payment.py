"""Checkout skip, forged or repeated payment proof (FR-11). TODO.

check: flow "payment_webhook": common.signing.verify_webhook (always=True); state must be
  "created", order and amount must match; move to "paid" atomically (WEBHOOK_REPLAY otherwise).
  flow "confirm": payment_id must be "paid" for this order and user; reserve "used" atomically.
after: flow "checkout" 2xx: store pay record {order_id, amount (from backend response), user,
  state=created} and keys.payment_company. flow "confirm": commit or release.
"""
from gateway.context import Ctx, Result, Upstream

FLOWS = {"checkout", "payment_webhook", "confirm"}


async def check(ctx: Ctx) -> Result:
    if not ctx.rule or ctx.rule.flow not in FLOWS:
        return Result.ok()
    raise NotImplementedError


async def after(ctx: Ctx, up: Upstream) -> Result | None:
    return None
