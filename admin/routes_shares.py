"""Explicit sharing grants, /admin/v1/shares (docs/contracts.md sections 8 and 11, BRD FR-09, D11).

A grant is the Redis key the gateway reads (section 8). The `share_grants` table is the durable record: a live grant
and a withdrawn one are both kept there, and reconcile() at admin start and every SWEEP_SECONDS makes the Redis keys
match it, so a restored or failed-over Redis does not keep a withdrawn grant. Every write is a company admin action
with a fresh second factor. Its audit line commits before the grant takes effect, and a refused or failed attempt is audited too.
"""
import asyncio
import logging
import time
import uuid
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from redis.exceptions import RedisError, WatchError

from admin.auth import User, require_admin
from admin.routes_rules import EMAIL_PATTERN, ID_PATTERN, require_admin_step_up
from common import keys, seed

router = APIRouter()
log = logging.getLogger("admin.shares")
SWEEP_SECONDS = 30  # longest a grant restored into Redis stays honoured while the admin service runs
TYPE_PATTERN = r"^[a-z][a-z0-9_]{0,30}$"
# Types the gateway and demo API honour end to end. invoice is left out: its response guard blocks a granted
# invoice (open finding, needs a security decision). shortcut: add a type only after its grant test passes end to end.
GRANTABLE_TYPES = frozenset({"order"})
MAX_GRANT_SECONDS = 365 * 24 * 3600  # a grant has a bounded life; the gateway honours whatever TTL it is given


class GrantIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    type: str = Field(pattern=TYPE_PATTERN)
    id: str = Field(pattern=ID_PATTERN)
    email: str = Field(pattern=EMAIL_PATTERN)  # grantee; must be an account of the same company
    level: Literal["read", "update"]           # no delete level: DELETE, export and share are never granted
    reason: str = Field(max_length=200, pattern=r"\S")
    expires_at: int = Field(gt=0)              # unix seconds, required; at most one year ahead (checked in the handler)


def _grant_key_parts(key: str) -> tuple[str, str, str]:
    """h:{company}:grant:{type}:{id}:{user} -> (type, record id, user). Key parts never contain ':'."""
    _, _, _, type_, record, user = key.split(":")
    return type_, record, user


def _live(expires_at: str | None, now: float) -> bool:
    return expires_at is not None and float(expires_at) > now


def _log(store, user: User, action: str, target: str, detail: str) -> None:
    """Refused attempts: committed on their own, so the log shows the attempt even though nothing changed."""
    store.audit(user.company, user.username, action, target, detail)


async def _find(redis, company: str, grant_id: str) -> str | None:
    async for key in redis.scan_iter(match=f"h:{company}:grant:*"):  # shortcut: scan per company, fine for demo volume; index if grants grow
        if await redis.hget(key, "grant_id") == grant_id:
            return key
    return None


async def reconcile(app) -> None:
    """Makes the gateway's grant keys match the store. The lock keeps a create or withdraw from interleaving."""
    redis, store = app.state.redis, app.state.store
    async with app.state.grant_lock:
        rows = []
        for company in sorted(set(seed.COMPANIES) | {u["company"] for u in app.state.users.values() if u["company"]}):  # API owner has no company
            with store.transaction(company) as c:
                rows += c.execute(
                    "SELECT grant_id, company, type, object_id, grantee, actions[1], "
                    "extract(epoch FROM expires_at)::bigint, revoked_at IS NOT NULL FROM share_grants "
                    "WHERE company = %s AND grant_id IS NOT NULL AND expires_at > now()", (company,)).fetchall()
        for grant_id, company, type_, record, grantee, level, expires_at, withdrawn in rows:
            key = keys.grant(company, type_, record, grantee)
            current = await redis.hget(key, "grant_id")
            detail = f"{type_}:{record} user:{grantee}"
            if withdrawn:
                if current == grant_id:
                    store.audit(company, "system", "share.reconcile.removed", f"grant:{grant_id}", detail)
                    await redis.delete(key)
            elif current != grant_id:
                store.audit(company, "system", "share.reconcile.restored", f"grant:{grant_id}", detail)
                async with redis.pipeline(transaction=True) as pipe:
                    pipe.hset(key, mapping={"company": company, "user": grantee, "level": level,
                                            "expires_at": str(expires_at), "grant_id": grant_id})
                    pipe.expireat(key, expires_at)
                    await pipe.execute()


async def sweep(app) -> None:
    """shortcut: a restored Redis is honoured for up to SWEEP_SECONDS, shorten it or check the store in the gateway."""
    while True:
        await asyncio.sleep(SWEEP_SECONDS)
        try:
            await reconcile(app)
        except Exception as exc:  # a Redis outage must not end the sweep
            log.warning("share.reconcile_failed error=%s", type(exc).__name__)


@router.get("/shares")
async def list_shares(request: Request, user: User = Depends(require_admin)):
    redis = request.app.state.redis
    items = []
    async for key in redis.scan_iter(match=f"h:{user.company}:grant:*"):
        grant = await redis.hgetall(key)
        if grant.get("company") != user.company or not _live(grant.get("expires_at"), time.time()):
            continue
        type_, record, grantee = _grant_key_parts(key)
        items.append({"id": grant["grant_id"], "type": type_, "record_id": record, "user_id": grantee,
                      "level": grant["level"], "expires_at": int(float(grant["expires_at"]))})
    return {"items": items}


@router.post("/shares", status_code=201)
async def create_share(body: GrantIn, request: Request, user: User = Depends(require_admin_step_up)):
    async with request.app.state.grant_lock:
        return await _create(request.app.state.redis, request.app.state.store, user, body)


async def _create(redis, store, user: User, body: GrantIn) -> dict:
    now = time.time()
    if body.expires_at <= now:
        raise HTTPException(422, "expires_at must be in the future")
    if body.expires_at > now + MAX_GRANT_SECONDS:
        raise HTTPException(422, "expires_at must be within one year")
    target = f"{body.type}:{body.id}"
    if body.type not in GRANTABLE_TYPES:
        _log(store, user, "share.create.refused", target, "type has no grant-aware route")
        raise HTTPException(422, "this record type cannot be shared")
    # Record and grantee must both belong to the admin's company; the same 404 for both, so IDs of others are not found.
    if await redis.hget(keys.owner(body.type, body.id), "company") != user.company:
        _log(store, user, "share.create.refused", target, "record not in company")
        raise HTTPException(404, "not found")
    account = await redis.hgetall(keys.account(body.email))
    if account.get("company") != user.company or not account.get("user_id"):
        _log(store, user, "share.create.refused", target, "grantee not in company")
        raise HTTPException(404, "not found")
    grantee, grant_id = account["user_id"], uuid.uuid4().hex
    key = keys.grant(user.company, body.type, body.id, grantee)
    async with redis.pipeline(transaction=True) as pipe:
        await pipe.watch(key)  # the check and the write cannot interleave with another grant on this key
        if _live(await pipe.hget(key, "expires_at"), now):
            _log(store, user, "share.create.refused", target, "an active grant already exists; withdraw it first")
            raise HTTPException(409, "an active grant already exists for this record and user")
        with store.transaction(user.company) as c:  # audit commits before the grant takes effect
            store.audit(user.company, user.username, "share.create", f"grant:{grant_id}",
                        f"{target} user:{grantee} level:{body.level} expires:{body.expires_at} reason:{body.reason}")
            # An older stored grant on this key (Redis lost it) is superseded, or the sweep could bring it back.
            c.execute("UPDATE share_grants SET revoked_at = now() WHERE company = %s AND type = %s AND object_id = %s "
                      "AND grantee = %s AND revoked_at IS NULL", (user.company, body.type, body.id, grantee))
            c.execute("INSERT INTO share_grants (grant_id, company, type, object_id, grantee, actions, expires_at, "
                      "reason, created_by) VALUES (%s, %s, %s, %s, %s, %s, to_timestamp(%s), %s, %s)",
                      (grant_id, user.company, body.type, body.id, grantee, [body.level], body.expires_at, body.reason,
                       user.username))
        try:
            pipe.multi()
            pipe.hset(key, mapping={"company": user.company, "user": grantee, "level": body.level,
                                    "expires_at": str(body.expires_at), "grant_id": grant_id})
            pipe.expireat(key, body.expires_at)
            await pipe.execute()
        except (WatchError, RedisError) as exc:
            # Not confirmed: marking the stored grant withdrawn makes the sweep remove the key if the write did land.
            with store.transaction(user.company) as c:
                store.audit(user.company, user.username, "share.create.aborted", f"grant:{grant_id}",
                            f"{target} user:{grantee} write not confirmed: {type(exc).__name__}")
                c.execute("UPDATE share_grants SET revoked_at = now() WHERE company = %s AND grant_id = %s "
                          "AND revoked_at IS NULL", (user.company, grant_id))
            raise HTTPException(409 if isinstance(exc, WatchError) else 503, "grant not confirmed, try again")
    return {"id": grant_id, "type": body.type, "record_id": body.id, "user_id": grantee,
            "level": body.level, "expires_at": body.expires_at}


@router.delete("/shares/{grant_id}", status_code=204)
async def withdraw_share(grant_id: str, request: Request, user: User = Depends(require_admin_step_up)):
    async with request.app.state.grant_lock:
        return await _withdraw(request.app.state.redis, request.app.state.store, user, grant_id)


async def _withdraw(redis, store, user: User, grant_id: str) -> Response:
    key = await _find(redis, user.company, grant_id)
    if key is None:
        # Redis may have lost the key; the stored grant must still be withdrawable or the sweep would restore it.
        with store.transaction(user.company) as c:
            row = c.execute(
                "SELECT type, object_id, grantee FROM share_grants WHERE grant_id = %s AND company = %s "
                "AND revoked_at IS NULL AND expires_at > now()", (grant_id, user.company)).fetchone()
        if row is None:
            _log(store, user, "share.withdraw.refused", f"grant:{grant_id[:64]}", "no such grant")
            raise HTTPException(404, "not found")
        with store.transaction(user.company) as c:
            store.audit(user.company, user.username, "share.withdraw", f"grant:{grant_id}",
                        f"{row[0]}:{row[1]} user:{row[2]}")
            c.execute("UPDATE share_grants SET revoked_at = now() WHERE company = %s AND grant_id = %s "
                      "AND revoked_at IS NULL", (user.company, grant_id))
        return Response(status_code=204)
    type_, record, grantee = _grant_key_parts(key)
    async with redis.pipeline(transaction=True) as pipe:
        await pipe.watch(key)
        if await pipe.hget(key, "grant_id") != grant_id:  # replaced or withdrawn since the lookup
            _log(store, user, "share.withdraw.refused", f"grant:{grant_id}", "grant changed before withdrawal")
            raise HTTPException(404, "not found")
        with store.transaction(user.company) as c:  # the withdrawal is recorded before the key is removed
            store.audit(user.company, user.username, "share.withdraw", f"grant:{grant_id}",
                        f"{type_}:{record} user:{grantee}")
            c.execute("UPDATE share_grants SET revoked_at = now() WHERE company = %s AND grant_id = %s "
                      "AND revoked_at IS NULL", (user.company, grant_id))
        try:
            pipe.multi()
            pipe.delete(key)
            await pipe.execute()
        except (WatchError, RedisError) as exc:
            # The withdrawal stays recorded, so reconcile() removes the key at the next start. Retry this DELETE.
            store.audit(user.company, user.username, "share.withdraw.aborted", f"grant:{grant_id}",
                        f"{type_}:{record} user:{grantee} key still set: {type(exc).__name__}")
            raise HTTPException(409 if isinstance(exc, WatchError) else 503, "grant not withdrawn, retry")
    return Response(status_code=204)
