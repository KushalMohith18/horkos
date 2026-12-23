"""Timeline, event detail, feedback, revoke and unblock, audit. Mounted under /admin/v1 by admin.app.

Company comes only from the verified session. Every ID is looked up inside that company, so a foreign ID is 404.
Each change writes its audit row in the same transaction as the change; if either fails, neither is kept.
"""
import time
from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, Field

from admin.auth import User, require_admin, require_user
from common import keys
from common.reasons import MESSAGES

router = APIRouter()

TOTALS = ("allow", "flag", "would_block", "block", "revoke")
GROUP_SECONDS = 60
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
                  event_id: Optional[str] = None) -> None:
    """Audit row, optional feedback row and optional Redis change commit together or not at all."""
    store = request.app.state.store
    async with store.lock:
        try:
            with store.transaction() as c:
                store.audit(c, user.company, user.username, action, target, detail)
                if event_id is not None:
                    store.feedback(c, user.company, event_id, detail, user.username)
                if redis_op is not None:
                    await redis_op()
        except Exception:
            raise HTTPException(503, "change failed; nothing was saved")


def _session_known(store, company: str, ref: str) -> bool:
    return any(e["session_ref"] == ref for e in store.session_events(company))


def _user_known(store, company: str, user_id: str) -> bool:
    try:
        keys.safe(user_id)
    except ValueError:
        return False
    return store.user_known(company, user_id)


def _group(rows: list[dict]) -> list[dict]:
    """Denials of one kind by one user with the same first reason, within GROUP_SECONDS, become one item."""
    items: list[dict] = []
    open_groups: dict[tuple, dict] = {}
    for r in rows:
        key = (r["user_id"], r["decision"], (r["reasons"] or [None])[0])
        group = open_groups.get(key)
        if r["decision"] != "allow" and group is not None and group["_oldest"] - r["ts"] <= GROUP_SECONDS:
            group["count"] += 1
            group["_oldest"] = r["ts"]
            continue
        item = {"id": r["id"], "ts": r["ts"], "user_id": r["user_id"], "role": r["role"], "operation": r["operation"],
                "decision": r["decision"], "reasons": r["reasons"], "status": r["status"], "count": 1,
                "_oldest": r["ts"]}
        items.append(item)
        if r["decision"] != "allow":
            open_groups[key] = item
    for item in items:
        del item["_oldest"]
    return items


@router.get("/summary")
async def summary(request: Request, minutes: int = Query(60, ge=1, le=1440), user: User = Depends(require_user)):
    store, redis = request.app.state.store, request.app.state.redis
    totals = dict.fromkeys(TOTALS, 0)
    for _, decision, n in store.counts(user.company, time.time() - minutes * 60, minutes * 60):
        totals[decision] = totals.get(decision, 0) + n
    return {
        "mode": await redis.hget(keys.settings(user.company), "mode") or "alert",
        "learning": "ready" if await redis.exists(keys.model(user.company)) else "not_trained",
        "totals": totals,
        "open_incidents": totals["block"] + totals["revoke"],
    }


@router.get("/timeline")
async def timeline(request: Request, minutes: int = Query(60, ge=1, le=1440),
                   bucket: int = Query(10, ge=1, le=60), user: User = Depends(require_user)):
    store = request.app.state.store
    now, size = time.time(), bucket * 60
    since = now - minutes * 60
    found: dict[int, dict] = {}
    for start, decision, n in store.counts(user.company, since, size):
        found.setdefault(int(start), {})[decision] = n
    first = int(since // size * size)
    buckets = []
    for start in range(first, int(now) + 1, size):
        row = found.get(start, {})
        buckets.append({"ts": start, **{k: row.get(k, 0) for k in TOTALS}})
    return {"buckets": buckets}


@router.get("/events")
async def list_events(request: Request,
                      decision: Optional[Literal["allow", "flag", "would_block", "block", "revoke"]] = None,
                      user: Optional[str] = Query(None, max_length=64),
                      before: Optional[float] = None,
                      limit: int = Query(50, ge=1, le=200),
                      current: User = Depends(require_user)):
    rows = request.app.state.store.events(current.company, decision, user, before, limit)
    return {"items": _group(rows), "next": rows[-1]["ts"] if len(rows) == limit else None}


@router.get("/events/{event_id}")
async def event_detail(event_id: str, request: Request, current: User = Depends(require_user)):
    event = request.app.state.store.get_event(current.company, event_id)
    if event is None:
        raise HTTPException(404, "not found")
    revoked = bool(event["session_ref"]) and await request.app.state.redis.exists(
        keys.revoked(current.company, event["session_ref"]))
    return {
        **event,
        "messages": [MESSAGE_BY_CODE[code] for code in event["reasons"] if code in MESSAGE_BY_CODE],
        "action": ACTIONS.get(event["decision"], ""),
        "call_chain": event["snapshot"].get("recent_ops", []),
        "session_revoked": bool(revoked),
    }


@router.post("/events/{event_id}/feedback", status_code=204)
async def event_feedback(event_id: str, body: FeedbackBody, request: Request,
                         admin: User = Depends(require_admin)):
    if request.app.state.store.get_event(admin.company, event_id) is None:
        raise HTTPException(404, "not found")
    await _change(request, admin, "event.feedback", f"event:{event_id}", body.verdict, event_id=event_id)
    return Response(status_code=204)


@router.post("/sessions/{ref}/revoke", status_code=204)
async def revoke_session(ref: str, body: ReasonBody, request: Request, admin: User = Depends(require_admin)):
    if not _session_known(request.app.state.store, admin.company, ref):
        raise HTTPException(404, "not found")
    redis, key = request.app.state.redis, keys.revoked(admin.company, ref)
    await _change(request, admin, "session.revoke", f"session:{ref}", body.reason,
                  redis_op=lambda: redis.set(key, "1", ex=SESSION_TTL))
    return Response(status_code=204)


@router.post("/sessions/{ref}/unblock", status_code=204)
async def unblock_session(ref: str, body: ReasonBody, request: Request, admin: User = Depends(require_admin)):
    if not _session_known(request.app.state.store, admin.company, ref):
        raise HTTPException(404, "not found")
    redis, key = request.app.state.redis, keys.revoked(admin.company, ref)
    await _change(request, admin, "session.unblock", f"session:{ref}", body.reason,
                  redis_op=lambda: redis.delete(key))
    return Response(status_code=204)


@router.post("/users/{user_id}/unblock", status_code=204)
async def unblock_user(user_id: str, body: ReasonBody, request: Request, admin: User = Depends(require_admin)):
    if not _user_known(request.app.state.store, admin.company, user_id):
        raise HTTPException(404, "not found")
    redis, c = request.app.state.redis, admin.company
    keys_to_clear = [keys.lock(c, user_id), keys.risk(c, user_id), keys.object_miss(c, user_id)]
    await _change(request, admin, "user.unblock", f"user:{user_id}", body.reason,
                  redis_op=lambda: redis.delete(*keys_to_clear))
    return Response(status_code=204)


@router.get("/audit")
async def audit_log(request: Request, before: Optional[int] = None, limit: int = Query(50, ge=1, le=200),
                    user: User = Depends(require_user)):
    rows = request.app.state.store.audit_list(user.company, before, limit)
    return {"items": rows, "next": rows[-1]["id"] if len(rows) == limit else None}
