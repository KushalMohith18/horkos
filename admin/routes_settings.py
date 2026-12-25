"""GET /settings and PUT /settings/mode (contracts.md section 11). Company comes only from the session."""
import json
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from admin.auth import User, require_admin, require_company_user, require_step_up
from admin.routes_rules import all_approved, save_mode
from admin.routes_timeline import _change
from common import keys

router = APIRouter()


class ModeBody(BaseModel):
    mode: Literal["alert", "block"]


class SignalsBody(BaseModel):
    device_signals: bool                                   # consent: off unless the company records it
    signals_retention_days: int = Field(ge=1, le=90)


async def _mode(redis, company: str) -> str | None:
    mode = await redis.hget(keys.settings(company), "mode")
    return mode if mode in ("alert", "block") else None     # null, as in /summary: the gateway refuses here too


async def _all_approved(app, company: str) -> bool:
    """Every published rule is approved and no row waits for approval. Nothing published means not approved."""
    raw = await app.state.redis.get(keys.rules(company))
    rows = json.loads(raw) if raw else []
    return bool(rows) and all(row.get("approved") is True for row in rows) and all_approved(app.state.store, company)


@router.get("/settings")
async def get_settings(request: Request, user: User = Depends(require_company_user)):
    redis = request.app.state.redis
    return {"mode": await _mode(redis, user.company), "all_approved": await _all_approved(request.app, user.company)}


@router.put("/settings/mode")
async def put_mode(body: ModeBody, request: Request, user: User = Depends(require_admin),
                   _: User = Depends(require_step_up)):
    redis, company = request.app.state.redis, user.company

    async def apply():
        previous = await redis.hget(keys.settings(company), "mode")
        # the stored mode is never weaker than the live one: block is stored before Redis, alert only after it
        if body.mode == "block":
            save_mode(request.app.state.store, company, body.mode)
        # shadow keys next: if clearing fails the mode stays where it was
        if body.mode == "block":  # alert-mode consequences must not outlive alert mode
            async for key in redis.scan_iter(match=f"h:{company}:shadow:*", count=500):
                await redis.delete(key)
        await redis.hset(keys.settings(company), "mode", body.mode)
        if body.mode == "alert":
            try:
                save_mode(request.app.state.store, company, body.mode)
            except Exception:
                # the 503 must match the live mode: put the previous mode back in Redis (the stored one is never weaker)
                if previous is None:
                    await redis.hdel(keys.settings(company), "mode")
                else:
                    await redis.hset(keys.settings(company), "mode", previous)
                raise
        await redis.hincrby(keys.settings(company), "config_version", 1)

    async def gate():
        if body.mode == "block" and not await _all_approved(request.app, company):
            raise HTTPException(409, "every access row must be approved before block mode")

    # gate and write share _change's rules_lock critical section: no rule edit can land between them
    await _change(request, user, "settings.mode", "settings:mode", body.mode, redis_op=apply, gate=gate)
    return {"mode": body.mode, "all_approved": await _all_approved(request.app, company)}


@router.put("/settings/signals")
async def put_signals(body: SignalsBody, request: Request, user: User = Depends(require_admin),
                      _: User = Depends(require_step_up)):
    redis, company = request.app.state.redis, user.company
    flag = "1" if body.device_signals else "0"

    async def apply():
        await redis.hset(keys.settings(company), mapping={"device_signals": flag,
                                                          "signals_retention_days": body.signals_retention_days})
        async for key in redis.scan_iter(match=f"h:{company}:sig:*", count=500):
            if body.device_signals:       # shorter retention applies to keys already stored (LT: never lengthens)
                await redis.expire(key, body.signals_retention_days * 86400, lt=True)
            else:                         # consent withdrawn: stored device and network data goes now
                await redis.delete(key)
        await redis.hincrby(keys.settings(company), "config_version", 1)

    detail = f"device_signals={flag} signals_retention_days={body.signals_retention_days}"
    await _change(request, user, "settings.signals", "settings:signals", detail, redis_op=apply)
    return {"device_signals": body.device_signals, "signals_retention_days": body.signals_retention_days}
