"""Object ownership (FR-06, FR-07). TODO.

check: for every rule.object_refs in path, query or body, read keys.owner(type, id).
  other company -> OTHER_COMPANY (high); other user -> NOT_OWNER (high), unless admin and
  rule.admin_any_object (audit it); missing -> UNKNOWN_OWNER (block, so alert mode says would_block).
  Count denied IDs in keys.object_miss for ID_ENUMERATION. Set ctx.snapshot.owner_match.
after: on 2xx, record rule.creates with HSETNX before the response is returned (never overwrite,
  never learn from reads); check "response" refs and withhold with RESPONSE_LEAK.
"""
from gateway.context import Ctx, Result, Upstream


def applies(ctx: Ctx) -> bool:
    return bool(ctx.rule and ctx.claims and (ctx.rule.object_refs or ctx.rule.creates))


async def check(ctx: Ctx) -> Result:
    if not applies(ctx):
        return Result.ok()
    raise NotImplementedError


async def after(ctx: Ctx, up: Upstream) -> Result | None:
    return None
