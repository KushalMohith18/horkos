"""Object ownership (FR-06, FR-07). Owners come only from successful creates; reads never teach ownership.

An explicit grant (D11) lets one user of the owner's company touch one record: "read" allows GET only,
"update" also allows PUT and PATCH. DELETE, export and share operations are never granted.
"""
import json
import logging
import math
import time

from common import keys
from common.reasons import Reason
from common.rules import Creates
from gateway import rebuild
from gateway.checks.risk import REVOKE_AFTER
from gateway.context import Ctx, Result, Upstream

log = logging.getLogger("horkos.ownership")
# Distinct denied IDs per user before ID_ENUMERATION. Not above REVOKE_AFTER: a revoked session sends no more.
ENUM_LIMIT = REVOKE_AFTER
MISS_TTL = 600      # seconds
GRANT_METHODS = {
    "read": frozenset({"GET"}),
    "update": frozenset({"GET", "PUT", "PATCH"}),
}
# Export and sharing are their own permissions (FR-08), not part of "read" or "update".
NEVER_GRANTED = frozenset({"export", "share", "shares", "grant", "grants"})


def applies(ctx: Ctx) -> bool:
    return bool(ctx.rule and ctx.claims and (ctx.rule.object_refs or ctx.rule.creates))


async def _owners(ctx: Ctx, pairs: list) -> list[dict]:
    """One round trip for all IDs. Raises ValueError for an unsafe ID (keys.owner)."""
    pipe = ctx.redis.pipeline(transaction=False)
    for type_, id_ in pairs:
        pipe.hgetall(keys.owner(type_, id_))
    return await pipe.execute()


def _body_values(body, name: str) -> list:
    """'order_id' is a field of an object body; '[].order_id' is that field of every item of a top-level array."""
    if name.startswith("[]."):
        items, name = body if isinstance(body, list) else [], name[3:]
    else:
        items = [body]
    return [item.get(name) for item in items if isinstance(item, dict)]


def _verdict(ctx: Ctx, owner: dict) -> Reason | None:
    """None when the caller may touch the object."""
    if not owner:
        return Reason.UNKNOWN_OWNER
    if owner.get("company") != ctx.claims.company:
        return Reason.OTHER_COMPANY
    if owner.get("owner") == ctx.claims.sub:
        return None
    if ctx.claims.role == "admin" and ctx.rule.admin_any_object:
        return None         # same company only; the decision event records this admin access
    return Reason.NOT_OWNER


def _statement(ctx: Ctx, type_: str, id_: str, grant: dict) -> str:
    """The grant as the API sees it. The gateway MAC covers it, so the API can trust these fields as signed."""
    return json.dumps({"grant_id": grant["grant_id"], "company": ctx.claims.company, "user": ctx.claims.sub,
                       "type": type_, "id": id_, "method": ctx.method.upper(), "level": grant["level"],
                       "expires_at": grant["expires_at"]}, separators=(",", ":"), sort_keys=True)


async def _grant(ctx: Ctx, type_: str, id_: str) -> dict | None:
    """The grant record when an explicit grant for this caller, record and method exists and is live; else None.

    Only called for the owner's company (see _verdict). The grant record must name the caller's company and
    user as well as sit under the company-scoped key, so a hand-written record cannot cross companies.
    """
    if NEVER_GRANTED & {s.lower() for s in ctx.rule.path.split("/")}:
        return None
    # The grant covers the record's own route only: "/orders/{order_id}", not "/orders/{order_id}/transfer".
    if not ctx.rule.path.rsplit("/", 1)[-1].startswith("{"):
        return None
    grant = await ctx.redis.hgetall(keys.grant(ctx.claims.company, type_, id_, ctx.claims.sub))
    if not grant or grant.get("company") != ctx.claims.company or grant.get("user") != ctx.claims.sub:
        return None
    methods = GRANT_METHODS.get(grant.get("level", ""))
    if methods is None or ctx.method.upper() not in methods:
        return None
    try:
        if not time.time() < float(grant.get("expires_at", "")) < math.inf:     # nan and inf are refused
            return None
    except ValueError:
        return None
    return grant if grant.get("grant_id") else None


async def _allowed(ctx: Ctx, type_: str, id_: str, owner: dict) -> tuple[Reason | None, dict | None]:
    """(reason to refuse or None, grant record that allowed it or None)."""
    reason = _verdict(ctx, owner)
    if reason is not Reason.NOT_OWNER:
        return reason, None
    grant = await _grant(ctx, type_, id_)
    return (None, grant) if grant else (reason, None)


async def _deny(ctx: Ctx, denied: list[tuple[str, str, Reason]]) -> Result:
    key = keys.object_miss(ctx.claims.company, ctx.claims.sub)
    if ctx.mode == "alert":
        key = keys.shadow(key)
    pipe = ctx.redis.pipeline(transaction=True)
    pipe.sadd(key, *(f"{t}:{i}" for t, i, _ in denied)).expire(key, MISS_TTL).scard(key)
    _, _, distinct = await pipe.execute()
    reasons = [denied[0][2]]
    # The caller sent this ID. Never record one read from a response: it may name another company's object.
    ctx.snapshot.object_id = f"{denied[0][0]}:{denied[0][1]}"
    if distinct >= ENUM_LIMIT:
        reasons.append(Reason.ID_ENUMERATION)
    return Result("block", reasons, 403, False, "high")


async def check(ctx: Ctx) -> Result:
    if not applies(ctx) or not ctx.rule.object_refs:
        return Result.ok()
    pairs = []
    shareable = set()       # a grant opens only the record the route itself addresses
    for ref in ctx.rule.object_refs:
        if ref.location == "path":
            values = [ctx.path_params[ref.name]]   # KeyError: table and route disagree, fail closed
        elif ref.location == "query":
            values = [ctx.query.get(ref.name)]
        elif ref.location == "body":
            values = _body_values(ctx.json, ref.name)
        else:
            continue                                # response refs are checked after forwarding
        for value in values:
            if value is None:
                continue
            try:
                keys.owner(ref.type, value)         # validates type and ID (non-string too)
            except ValueError:
                return Result.block(Reason.BAD_REQUEST, always=True)
            pairs.append((ref.type, value))
            if ref.location == "path" and ctx.rule.path.endswith(f"/{{{ref.name}}}"):
                shareable.add((ref.type, value))
    if not pairs:
        return Result.ok()
    denied = []
    used = None             # (type, id, grant record) of the grant on the requested record
    for (type_, value), owner in zip(pairs, await _owners(ctx, pairs)):
        if (type_, value) in shareable:
            reason, grant = await _allowed(ctx, type_, value, owner)
        else:
            reason, grant = _verdict(ctx, owner), None
        if reason is not None:
            denied.append((type_, value, reason))
        elif grant and used is None:
            used = (type_, value, grant)
    ctx.snapshot.owner_match = not denied and used is None     # a grant is not ownership
    if denied:
        return await _deny(ctx, denied)
    if used:
        type_, value, grant = used
        ctx.snapshot.grant_id = grant["grant_id"]
        ctx.grant = _statement(ctx, type_, value, grant)
    return Result.ok()


async def _record_owner(ctx: Ctx, creates: Creates, data) -> None:
    """HSETNX inside MULTI: an existing owner is never overwritten. The response is kept on failure.

    Redis is written first, so the creator keeps access even when PostgreSQL is down. The durable copy is best effort
    here: the response is already sent, and a failed write is logged.
    """
    try:
        id_ = data[creates.response_field]
        key = keys.owner(creates.type, id_)                 # validates the ID before it is stored
        pipe = ctx.redis.pipeline(transaction=True)
        pipe.hsetnx(key, "company", ctx.claims.company).hsetnx(key, "owner", ctx.claims.sub)
        await pipe.execute()
        await rebuild.record_owner(ctx.claims.company, creates.type, id_, ctx.claims.sub)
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


def _leak(severity: str = "high") -> Result:
    return Result("block", [Reason.RESPONSE_LEAK], 403, False, severity)


async def _check_response(ctx: Ctx, data) -> Result | None:
    """Raising means "cannot verify": after_failed then withholds the response."""
    pairs = []
    for ref in ctx.rule.object_refs:
        if ref.location != "response":
            continue
        for value in _response_values(data, ref.name):
            if value is not None:               # e.g. invoice_id is null before payment
                pairs.append((ref.type, value))
    used = None
    for (type_, value), owner in zip(pairs, await _owners(ctx, pairs)):
        reason, grant = await _allowed(ctx, type_, value, owner)
        if reason is not None:
            return _leak()
        used = used or grant
    if used:
        ctx.snapshot.grant_id = ctx.snapshot.grant_id or used["grant_id"]   # the grant on the requested record wins
    return None


async def after(ctx: Ctx, up: Upstream) -> Result | None:
    if ctx.claims is None or ctx.rule is None:
        return None
    if up.outcome != "response" or up.status is None or not 200 <= up.status < 300:
        return None
    if ctx.rule.creates:
        await _record_owner(ctx, ctx.rule.creates, up.json)
    if _guards_response(ctx):
        return await _check_response(ctx, up.json)
    return None


def _guards_response(ctx: Ctx) -> bool:
    return any(r.location == "response" for r in ctx.rule.object_refs)


def after_failed(ctx: Ctx, up: Upstream) -> Result | None:
    """after() timed out or raised: an unchecked response is withheld. Our failure does not count against the user."""
    if ctx.claims is None or ctx.rule is None or not _guards_response(ctx):
        return None
    if up.outcome != "response" or up.status is None or not 200 <= up.status < 300:
        return None
    return _leak("low")
