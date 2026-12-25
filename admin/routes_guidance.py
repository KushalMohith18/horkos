"""Suggestions for denial reasons and rule templates, /admin/v1/guidance (docs/contracts.md section 11).

Applying a template is the same edit as PATCH /access-rules/{id}: admin, fresh second factor, version check, audited,
and the row is left unapproved until approved.
"""
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict

from admin import guidance
from admin.auth import User, require_company_user
from admin.routes_rules import RuleEdit, _row, edit_rule, require_admin_step_up
from common.reasons import MESSAGES, Reason
from common.rules import Rule

router = APIRouter()


class ApplyTemplate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: int
    rule_id: int


@router.get("/guidance/reasons")
async def reasons(user: User = Depends(require_company_user)):
    return {"items": [{"code": code.value, "message": MESSAGES[code], "suggestion": guidance.SUGGESTIONS[code]}
                      for code in Reason]}


@router.get("/guidance/templates")
async def templates(user: User = Depends(require_company_user)):
    return {"items": guidance.TEMPLATES}


@router.post("/guidance/templates/{template_id}/apply")
async def apply_template(template_id: str, body: ApplyTemplate, request: Request,
                         user: User = Depends(require_admin_step_up)):
    template = guidance.template(template_id)
    if template is None:
        raise HTTPException(404, "not found")
    with request.app.state.store.transaction(user.company) as c:
        row = _row(c, user.company, body.rule_id)
    if row is None:
        request.app.state.store.audit(user.company, user.username, "access_rule.edit.refused", "access_rules",
                                      "missing id")
        raise HTTPException(404, "not found")  # another company's row is the same as a missing one
    draft = Rule.model_validate_json(row[2])
    if template_id == "customers-only":
        if "customer" not in draft.roles:
            raise HTTPException(422, "customer is not a role of this operation")
        edits = {"roles": [role for role in draft.roles if role != "admin"]}  # removes admin only
    elif template_id == "lower-rate-limit":
        if draft.rate_limit_per_min <= 60:
            raise HTTPException(422, "rate limit is already at or below 60")
        edits = {"rate_limit_per_min": 60}
    else:
        edits = template["edits"]
    edit = RuleEdit(version=body.version, **edits)
    return await edit_rule(body.rule_id, edit, request, user)
