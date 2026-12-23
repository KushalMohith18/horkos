"""Sequence model scoring (FR-12, FR-13). TODO (currently "not trained", so nothing is scored).

check: keep history in keys.seq and keys.history (24 h); load keys.model(company); set ctx.score and
  ctx.snapshot. Above low threshold: flag. Above high: block sensitive operations.
Model maths belongs in gateway/model.py (no web code) so the trainer can import it.
"""
from gateway.context import Ctx, Result, Upstream


async def check(ctx: Ctx) -> Result:
    return Result.ok()


async def after(ctx: Ctx, up: Upstream) -> Result | None:
    return None
