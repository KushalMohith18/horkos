"""Object ownership (FR-06, FR-07). Owners come only from successful creates; reads never teach ownership."""
import logging

from common import keys
from common.reasons import Reason
from common.rules import Creates
from gateway.context import Ctx, Result, Upstream

log = logging.getLogger("horkos.ownership")
ENUM_LIMIT = 10     # distinct denied IDs per user before ID_ENUMERATION is added
MISS_TTL = 600      # seconds


def applies(ctx: Ctx) -> bool:
    return bool(ctx.rule and ctx.claims and (ctx.rule.object_refs or ctx.rule.creates))


async def _verdict(ctx: Ctx, type_: str, id_: str) -> Reason | None:
    """None when the caller may touch the object. Raises ValueError for an unsafe ID (keys.owner)."""
    owner = await ctx.redis.hgetall(keys.owner(type_, id_))
    if not owner:
        return Reason.UNKNOWN_OWNER
    if owner.get("company") != ctx.claims.company:
        return Reason.OTHER_COMPANY
    if owner.get("owner") == ctx.claims.sub:
        return None
    if ctx.claims.role == "admin" and ctx.rule.admin_any_object:
        return None         # same company only; the decision event records this admin access
    return Reason.NOT_OWNER


async def _deny(ctx: Ctx, denied: list[tuple[str, str, Reason]]) -> Result:
    key = keys.object_miss(ctx.claims.company, ctx.claims.sub)
    if ctx.mode == "alert":
        key = keys.shadow(key)
    pipe = ctx.redis.pipeline(transaction=True)
    pipe.sadd(key, *(f"{t}:{i}" for t, i, _ in denied)).expire(key, MISS_TTL).scard(key)
    _, _, distinct = await pipe.execute()
    reasons = [denied[0][2]]
    if distinct >= ENUM_LIMIT:
        reasons.append(Reason.ID_ENUMERATION)
    return Result("block", reasons, 403, False, "high")


async def check(ctx: Ctx) -> Result:
    if not applies(ctx) or not ctx.rule.object_refs:
        return Result.ok()
    pairs = []
    for ref in ctx.rule.object_refs:
        if ref.location == "path":
            value = ctx.path_params[ref.name]      # KeyError: table and route disagree, fail closed
        elif ref.location == "query":
            value = ctx.query.get(ref.name)
        elif ref.location == "body":
            value = ctx.json.get(ref.name) if isinstance(ctx.json, dict) else None
        else:
            continue                                # response refs are checked after forwarding
        if value is None:
            continue
        try:
            keys.owner(ref.type, value)             # validates type and ID (non-string too)
        except ValueError:
            return Result.block(Reason.BAD_REQUEST, always=True)
        pairs.append((ref.type, value))
    if not pairs:
        return Result.ok()
    denied = []
    for type_, value in pairs:
        reason = await _verdict(ctx, type_, value)
        if reason is not None:
            denied.append((type_, value, reason))
    ctx.snapshot.owner_match = not denied
    return await _deny(ctx, denied) if denied else Result.ok()


async def _record_owner(ctx: Ctx, creates: Creates, data) -> None:
    """HSETNX inside MULTI: an existing owner is never overwritten. The response is kept on failure."""
    try:
        key = keys.owner(creates.type, data[creates.response_field])
        pipe = ctx.redis.pipeline(transaction=True)
        pipe.hsetnx(key, "company", ctx.claims.company).hsetnx(key, "owner", ctx.claims.sub)
        await pipe.execute()
    except Exception as exc:
        log.error("owner not recorded: %s", type(exc).__name__)


def _response_values(data, name: str) -> list:
    """'items[].id' gives each item's id; 'invoice_id' gives that field. Missing parts raise (withheld)."""
    if "[]." in name:
        base, field = name.split("[].", 1)
        items = data[base]
        if not isinstance(items, list):
            raise TypeError("not a list")
        return [item[field] for item in items]
    return [data[name]]


async def _check_response(ctx: Ctx, data) -> Result | None:
    leak = Result("block", [Reason.RESPONSE_LEAK], 403, False, "high")
    try:
        for ref in ctx.rule.object_refs:
            if ref.location != "response":
                continue
            for value in _response_values(data, ref.name):
                if value is None:                   # e.g. invoice_id is null before payment
                    continue
                if await _verdict(ctx, ref.type, value) is not None:
                    return leak
    except Exception as exc:                         # cannot verify, so withhold
        log.error("response check failed: %s", type(exc).__name__)
        return leak
    return None


async def after(ctx: Ctx, up: Upstream) -> Result | None:
    if ctx.claims is None or ctx.rule is None:
        return None
    if up.outcome != "response" or up.status is None or not 200 <= up.status < 300:
        return None
    if ctx.rule.creates:
        await _record_owner(ctx, ctx.rule.creates, up.json)
    if any(r.location == "response" for r in ctx.rule.object_refs):
        return await _check_response(ctx, up.json)
    return None
