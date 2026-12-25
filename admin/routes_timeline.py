"""Timeline, event detail, feedback, revoke and unblock, active blocks, claim release, audit. Mounted under /admin/v1 by admin.app.

Company comes only from the verified session. Every ID is looked up inside that company, so a foreign ID is 404.
The audit row is committed before Redis is touched, so no change can exist without one. If Redis then fails, a
"<action>.failed" row is added.
"""
import asyncio
import logging
import math
import time
from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, Field

from admin.auth import User, require_admin, require_company_user, require_step_up
from admin.severity import severity
from common import db, keys
from common.reasons import MESSAGES

router = APIRouter()
log = logging.getLogger(__name__)

TOTALS = ("allow", "flag", "would_block", "block", "revoke")
SESSION_TTL = 86400
ACTIONS = {
    "allow": "Allowed.",
    "flag": "Allowed and flagged for review.",
    "would_block": "Would be blocked in alert mode.",
    "block": "Blocked.",
    "revoke": "Session revoked.",
}
MESSAGE_BY_CODE = {reason.value: text for reason, text in MESSAGES.items()}


class ReasonBody(BaseModel):
    reason: str = Field(min_length=1, max_length=500)


class FeedbackBody(BaseModel):
    verdict: Literal["false_positive", "confirmed"]


async def _change(request: Request, user: User, action: str, target: str, detail: str, redis_op=None,
                  event_id: Optional[str] = None, gate=None) -> None:
    """Commits the audit row (and feedback row), then makes the Redis change. Holds rules_lock, so a repair sweep
    never restores a revocation between the commit and the Redis change and undoes it. The caller must not hold
    rules_lock (it is not re-entrant); a gate check that must share the critical section is passed as gate."""
    store = request.app.state.store
    async with request.app.state.rules_lock:
        if gate is not None:
            await gate()  # raises to refuse the change: nothing is audited or written
        try:
            with store.transaction(user.company):
                store.audit(user.company, user.username, action, target, detail)
                if event_id is not None:
                    store.feedback(user.company, event_id, detail, user.username)
        except Exception:
            raise HTTPException(503, "change failed; nothing was saved")
        if redis_op is None:
            return
        try:
            await redis_op()
        except Exception:
            store.audit(user.company, user.username, f"{action}.failed", target, detail)
            raise HTTPException(503, "change failed; retry")


def _lift(company: str, statements: list[tuple[str, tuple]]) -> None:
    """Runs the durable-row statements in one company-scoped transaction (lifts and revocation inserts)."""
    conn = db.connect(db.ADMIN_ROLE, company)
    try:
        with conn.cursor() as cur:
            for sql, params in statements:
                cur.execute(sql, params)
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    finally:
        conn.close()


async def _unblock(company: str, statements: list[tuple[str, tuple]], redis, delete_keys: list[str]) -> None:
    """PostgreSQL first, then Redis. If PostgreSQL fails, the Redis keys stay and the request answers 503."""
    await asyncio.to_thread(_lift, company, statements)
    await redis.delete(*delete_keys)


def _storage_503(read, *args):
    """A storage error on a read must answer 503, not escape as a 500 with a stack trace."""
    try:
        return read(*args)
    except Exception as exc:
        log.error("admin storage read failed: %s", type(exc).__name__)  # class only: no message, args or bodies
        raise HTTPException(503, "storage unavailable; retry")


def _session_event(store, company: str, ref: str) -> dict | None:
    return next((e for e in _storage_503(store.session_events, company) if e["session_ref"] == ref), None)


def _user_known(store, company: str, user_id: str) -> bool:
    try:
        keys.safe(user_id)
    except ValueError:
        return False
    return _storage_503(store.user_known, company, user_id)


def _cursor(before: Optional[str]) -> Optional[tuple[float, str]]:
    """"ts" or "ts:id", as returned in `next`."""
    if before is None:
        return None
    ts, _, event_id = before.partition(":")
    try:
        value = float(ts)
    except ValueError:
        value = math.nan
    if not math.isfinite(value):
        raise HTTPException(422, "invalid request")
    return value, event_id


def _messages(codes: list[str]) -> list[str]:
    """One sentence per known reason code, in the order of the codes."""
    return [MESSAGE_BY_CODE[code] for code in codes if code in MESSAGE_BY_CODE]


@router.get("/summary")
async def summary(request: Request, minutes: int = Query(60, ge=1, le=1440), user: User = Depends(require_company_user)):
    store, redis = request.app.state.store, request.app.state.redis
    totals = dict.fromkeys(TOTALS, 0)
    for _, decision, n in _storage_503(store.counts, user.company, time.time() - minutes * 60, minutes * 60):
        totals[decision] = totals.get(decision, 0) + n
    mode = await redis.hget(keys.settings(user.company), "mode")
    return {
        "mode": mode if mode in ("alert", "block") else None,   # None: the gateway is refusing, not alerting
        "learning": "ready" if await redis.exists(keys.model(user.company)) else "not_trained",
        "totals": totals,
        "open_incidents": totals["block"] + totals["revoke"],
    }


@router.get("/timeline")
async def timeline(request: Request, minutes: int = Query(60, ge=1, le=1440),
                   bucket: int = Query(10, ge=1, le=60), user: User = Depends(require_company_user)):
    store = request.app.state.store
    now, size = time.time(), bucket * 60
    since = now - minutes * 60
    found: dict[int, dict] = {}
    for start, decision, n in _storage_503(store.counts, user.company, since, size):
        found.setdefault(int(start), {})[decision] = n
    first = int(since // size * size)
    buckets = []
    for start in range(first, int(now) + 1, size):
        row = found.get(start, {})
        buckets.append({"ts": start, **{k: row.get(k, 0) for k in TOTALS}})
    return {"buckets": buckets}


@router.get("/events")
async def list_events(request: Request,
                      decision: Optional[Literal["allow", "flag", "would_block", "block", "revoke", "refused"]] = None,
                      user: Optional[str] = Query(None, max_length=64),
                      before: Optional[str] = Query(None, max_length=200),
                      limit: int = Query(50, ge=1, le=200),
                      group: bool = True,
                      current: User = Depends(require_company_user)):
    rows = _storage_503(request.app.state.store.events, current.company, decision, user, _cursor(before), limit,
                        group)
    items = [{**row, "severity": severity(row["decision"], row["reasons"]), "messages": _messages(row["reasons"])}
             for row in rows]
    return {"items": items, "next": f"{rows[-1]['ts']!r}:{rows[-1]['id']}" if len(rows) == limit else None}


@router.get("/events/{event_id}")
async def event_detail(event_id: str, request: Request, current: User = Depends(require_company_user)):
    event = _storage_503(request.app.state.store.get_event, current.company, event_id)
    if event is None:
        raise HTTPException(404, "not found")
    revoked = bool(event["session_ref"]) and await request.app.state.redis.exists(
        keys.revoked(current.company, event["session_ref"]))
    snapshot = event["snapshot"]
    claim = _storage_503(request.app.state.store.claim_for_event, current.company, snapshot.get("claim_kind"),
                         snapshot.get("claim_reference"))
    return {
        **event,
        "severity": severity(event["decision"], event["reasons"]),
        "claim": claim,
        "messages": _messages(event["reasons"]),
        "object_id": snapshot.get("object_id"),
        "action": ACTIONS.get(event["decision"], ""),
        "call_chain": event["snapshot"].get("recent_ops", []),
        "session_revoked": bool(revoked),
    }


@router.post("/events/{event_id}/feedback", status_code=204)
async def event_feedback(event_id: str, body: FeedbackBody, request: Request,
                         admin: User = Depends(require_admin)):
    if _storage_503(request.app.state.store.get_event, admin.company, event_id) is None:
        raise HTTPException(404, "not found")
    await _change(request, admin, "event.feedback", f"event:{event_id}", body.verdict, event_id=event_id)
    return Response(status_code=204)


async def _revoke(company: str, statements: list[tuple[str, tuple]], redis, key: str) -> None:
    """Redis first, so the session is refused at once even if PostgreSQL is down. The row follows so a rebuild restores
    it; a PostgreSQL error after the Redis set answers 503 and is audited as session.revoke.failed, and a retry repeats both."""
    await redis.set(key, "1", ex=SESSION_TTL)
    await asyncio.to_thread(_lift, company, statements)


@router.post("/sessions/{ref}/revoke", status_code=204)
async def revoke_session(ref: str, body: ReasonBody, request: Request, admin: User = Depends(require_admin)):
    event = _session_event(request.app.state.store, admin.company, ref)
    if event is None:
        raise HTTPException(404, "not found")
    redis, key = request.app.state.redis, keys.revoked(admin.company, ref)
    statements = [("INSERT INTO revocations (company, session_ref, user_id, reason, created_by, expires_at) "
                   "VALUES (%s, %s, %s, %s, %s, now() + make_interval(secs => %s))",
                   (admin.company, ref, event["user_id"], body.reason, admin.username, SESSION_TTL))]
    await _change(request, admin, "session.revoke", f"session:{ref}", body.reason,
                  redis_op=lambda: _revoke(admin.company, statements, redis, key))
    return Response(status_code=204)


@router.post("/sessions/{ref}/unblock", status_code=204)
async def unblock_session(ref: str, body: ReasonBody, request: Request, admin: User = Depends(require_admin),
                          _: User = Depends(require_step_up)):
    if _session_event(request.app.state.store, admin.company, ref) is None:
        raise HTTPException(404, "not found")
    redis, key = request.app.state.redis, keys.revoked(admin.company, ref)
    statements = [("UPDATE revocations SET lifted_at = now() WHERE company = %s AND session_ref = %s "
                   "AND lifted_at IS NULL", (admin.company, ref))]
    await _change(request, admin, "session.unblock", f"session:{ref}", body.reason,
                  redis_op=lambda: _unblock(admin.company, statements, redis, [key]))
    return Response(status_code=204)


@router.post("/users/{user_id}/unblock", status_code=204)
async def unblock_user(user_id: str, body: ReasonBody, request: Request, admin: User = Depends(require_admin),
                       _: User = Depends(require_step_up)):
    if not _user_known(request.app.state.store, admin.company, user_id):
        raise HTTPException(404, "not found")
    redis, c = request.app.state.redis, admin.company
    keys_to_clear = [keys.lock(c, user_id), keys.risk(c, user_id), keys.object_miss(c, user_id),
                     keys.revocations(c, user_id)]
    statements = [(f"UPDATE {table} SET lifted_at = now() WHERE company = %s AND user_id = %s AND lifted_at IS NULL",
                   (c, user_id)) for table in ("locks", "revocations")]
    await _change(request, admin, "user.unblock", f"user:{user_id}", body.reason,
                  redis_op=lambda: _unblock(c, statements, redis, keys_to_clear))
    return Response(status_code=204)


@router.get("/blocks")
async def blocks(request: Request, history: bool = False, user: User = Depends(require_company_user)):
    store = request.app.state.store
    if history:
        sessions, locked = _storage_503(store.block_history, user.company, 100)
    else:
        sessions, locked = _storage_503(store.active_blocks, user.company)
    return {"revoked_sessions": sessions, "locked_users": locked}


# KEYS[1] payment hash. A payment held as used goes back to paid; a missing key is never created.
RESTORE_PAYMENT_LUA = """
if redis.call('HGET', KEYS[1], 'state') == 'used' then redis.call('HSET', KEYS[1], 'state', 'paid') end
return 1
"""


@router.post("/claims/{claim_id}/release", status_code=204)
async def release_claim(claim_id: int, body: ReasonBody, request: Request, admin: User = Depends(require_admin),
                        _: User = Depends(require_step_up)):
    try:
        outcome, kind, reference = request.app.state.store.release_claim(admin.company, claim_id, admin.username,
                                                                         body.reason)
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(503, "change failed; nothing was saved")
    if outcome == "missing":
        raise HTTPException(404, "not found")
    if outcome == "not_claimed":
        raise HTTPException(409, "claim is not in use")
    if kind == "payment":
        try:
            await request.app.state.redis.eval(RESTORE_PAYMENT_LUA, 1, keys.payment(admin.company, reference))
        except Exception:
            raise HTTPException(503, "claim released in the database; payment not restored, retry the request")
    return Response(status_code=204)


@router.get("/audit")
async def audit_log(request: Request, before: Optional[int] = Query(None, ge=1, le=2**63 - 1), limit: int = Query(50, ge=1, le=200),
                    gateway: bool = True, user: User = Depends(require_company_user)):
    rows = _storage_503(request.app.state.store.audit_list, user.company, before, limit, gateway)
    return {"items": rows, "next": rows[-1]["id"] if len(rows) == limit else None}
