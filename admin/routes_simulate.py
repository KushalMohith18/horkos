"""Dry run of a draft access row for one user and one record, /admin/v1 (docs/contracts.md section 11).

Read only: nothing is written to the draft, the approved row, the route table, counters or revocations. The verdict
follows the gateway's role and ownership checks. Another company's user or record is 404, the same as a missing one.
Approval is reported apart from the decision, because a draft is not approved until an admin approves it.
"""
from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from admin.auth import User, require_company_user
from admin.routes_rules import ID_PATTERN, _view
from common import keys, seed
from common.rules import Rule

router = APIRouter()


class SimRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")
    type: Literal["user", "order", "invoice", "account", "card", "payment"]
    id: str = Field(pattern=ID_PATTERN)


class Simulate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    operation: str = Field(min_length=1, max_length=200)
    user_id: str = Field(pattern=ID_PATTERN)
    role: Literal["customer", "admin"]
    record: Optional[SimRecord] = None


@router.post("/access-rules/simulate")
async def simulate(body: Simulate, request: Request, user: User = Depends(require_company_user)):
    app, store, redis = request.app, request.app.state.store, request.app.state.redis
    with store.transaction(user.company) as c:
        row = c.execute("SELECT id, operation, draft, approved, change FROM access_rows "
                        "WHERE company = %s AND operation = %s", (user.company, body.operation)).fetchone()
    if row is None:
        raise HTTPException(404, "not found")
    draft = Rule.model_validate_json(row[2])
    known = {acc["user_id"] for acc in seed.ownership_import(user.company)["accounts"]}
    if body.user_id not in known and await redis.hget(keys.user(body.user_id), "company") != user.company:
        raise HTTPException(404, "not found")  # another company's user is the same as a missing one
    # The gateway checks request-side refs before forwarding; response refs are checked after, so they are not asked here.
    refs = [ref for ref in draft.object_refs if ref.location != "response"]
    if refs and body.record is None:
        raise HTTPException(422, "record required for this operation")
    reasons = []
    if body.record is not None:
        if not any(ref.type == body.record.type for ref in refs):
            raise HTTPException(422, "operation has no check on this record type")
        owner = await redis.hgetall(keys.owner(body.record.type, body.record.id))
        if owner and owner.get("company") != user.company:
            raise HTTPException(404, "not found")  # another company's record is the same as a missing one
        if not owner:
            reasons.append("UNKNOWN_OWNER")
        elif owner.get("owner") != body.user_id and not (body.role == "admin" and draft.admin_any_object):
            reasons.append("NOT_OWNER")
    if not draft.public and body.role not in draft.roles:
        reasons.insert(0, "ROLE_DENIED")
    decision = "deny" if reasons else "allow"
    store.audit(user.company, user.username, "access_rule.simulate", f"rule:{draft.operation}", decision)
    return {"operation": draft.operation, "decision": decision, "reasons": reasons,
            "approved": _view(row)["approved"]}
