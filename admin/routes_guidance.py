"""Suggestions for denial reasons and rule templates, /admin/v1/guidance (docs/contracts.md section 11).

Applying a template is the same edit as PATCH /access-rules/{id}: admin, fresh second factor, version check, audited,
and the row is left unapproved until approved.
"""
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict

from admin import guidance
from admin.auth import User, require_company_user
from admin.routes_rules import RuleEdit, edit_rule, require_admin_step_up
from common.reasons import MESSAGES, Reason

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
    edit = RuleEdit(version=body.version, **template["edits"])
    return await edit_rule(body.rule_id, edit, request, user)
