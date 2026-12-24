"""Explicit sharing grants, /admin/v1/shares (docs/contracts.md sections 8 and 11, BRD FR-09, D11).

A grant is the Redis key the gateway reads (section 8), so this API and the gateway cannot disagree. Withdrawal
deletes that key and takes effect on the next request. Every write is a company admin action with a fresh second
factor, and is audited before it takes effect.
"""
import time
import uuid
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from admin.auth import User, require_admin
from admin.routes_rules import EMAIL_PATTERN, ID_PATTERN, require_admin_step_up
from common import keys

router = APIRouter()
TYPE_PATTERN = r"^[a-z][a-z0-9_]{0,30}$"


class GrantIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    type: str = Field(pattern=TYPE_PATTERN)
    id: str = Field(pattern=ID_PATTERN)
    email: str = Field(pattern=EMAIL_PATTERN)  # grantee; must be an account of the same company
    level: Literal["read", "update"]           # no delete level: DELETE, export and share are never granted
    reason: str = Field(max_length=200, pattern=r"\S")
    expires_at: int = Field(gt=0)              # unix seconds, required


def _grant_key_parts(key: str) -> tuple[str, str, str]:
    """h:{company}:grant:{type}:{id}:{user} -> (type, record id, user). Key parts never contain ':'."""
    _, _, _, type_, record, user = key.split(":")
    return type_, record, user


async def _find(redis, company: str, grant_id: str) -> str | None:
    async for key in redis.scan_iter(match=f"h:{company}:grant:*"):  # shortcut: scan per company, fine for demo volume; index if grants grow
        if await redis.hget(key, "grant_id") == grant_id:
            return key
    return None


@router.get("/shares")
async def list_shares(request: Request, user: User = Depends(require_admin)):
    redis = request.app.state.redis
    items = []
    async for key in redis.scan_iter(match=f"h:{user.company}:grant:*"):
        grant = await redis.hgetall(key)
        if grant.get("company") != user.company or float(grant.get("expires_at", 0)) <= time.time():
            continue
        type_, record, grantee = _grant_key_parts(key)
        items.append({"id": grant["grant_id"], "type": type_, "record_id": record, "user_id": grantee,
                      "level": grant["level"], "expires_at": int(float(grant["expires_at"]))})
    return {"items": items}


@router.post("/shares", status_code=201)
async def create_share(body: GrantIn, request: Request, user: User = Depends(require_admin_step_up)):
    app, redis = request.app, request.app.state.redis
    if body.expires_at <= time.time():
        raise HTTPException(422, "expires_at must be in the future")
    # Record and grantee must both belong to the admin's company; the same 404 for both, so IDs of others are not found.
    if await redis.hget(keys.owner(body.type, body.id), "company") != user.company:
        raise HTTPException(404, "not found")
    account = await redis.hgetall(keys.account(body.email))
    if account.get("company") != user.company or not account.get("user_id"):
        raise HTTPException(404, "not found")
    grantee, grant_id = account["user_id"], uuid.uuid4().hex
    with app.state.store.transaction():  # audit commits before the grant takes effect
        app.state.store.audit(user.company, user.username, "share.create", f"grant:{grant_id}",
                              f"{body.type}:{body.id} user:{grantee} level:{body.level} "
                              f"expires:{body.expires_at} reason:{body.reason}")
    key = keys.grant(user.company, body.type, body.id, grantee)
    async with redis.pipeline(transaction=True) as pipe:
        pipe.hset(key, mapping={"company": user.company, "user": grantee, "level": body.level,
                                "expires_at": str(body.expires_at), "grant_id": grant_id})
        pipe.expireat(key, body.expires_at)
        await pipe.execute()
    return {"id": grant_id, "type": body.type, "record_id": body.id, "user_id": grantee,
            "level": body.level, "expires_at": body.expires_at}


@router.delete("/shares/{grant_id}", status_code=204)
async def withdraw_share(grant_id: str, request: Request, user: User = Depends(require_admin_step_up)):
    app, redis = request.app, request.app.state.redis
    key = await _find(redis, user.company, grant_id)
    if key is None:
        raise HTTPException(404, "not found")
    type_, record, grantee = _grant_key_parts(key)
    with app.state.store.transaction():  # audit commits before the grant is removed
        app.state.store.audit(user.company, user.username, "share.withdraw", f"grant:{grant_id}",
                              f"{type_}:{record} user:{grantee}")
    await redis.delete(key)
    return Response(status_code=204)
