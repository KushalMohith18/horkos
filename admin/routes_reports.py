"""GET /rate-limits/missing: approved write or sensitive operations still on the default limit (contracts.md section 11)."""
import json

from fastapi import APIRouter, Depends, HTTPException, Request

from admin.auth import User, require_company_user
from common import keys
from common.rules import Rule

DEFAULT_LIMIT = 120  # the route table default (common.rules.Rule.rate_limit_per_min)

router = APIRouter()


@router.get("/rate-limits/missing")
async def missing_limits(request: Request, user: User = Depends(require_company_user)):
    raw = await request.app.state.redis.get(keys.rules(user.company))
    if raw is None:
        raise HTTPException(503, "rules not published")  # missing data is never a default (contracts.md section 6)
    rules = [Rule.model_validate(row) for row in json.loads(raw)]
    return {"items": [r.operation for r in rules
                      if r.approved and (r.sensitivity == "sensitive" or r.method != "GET")
                      and r.rate_limit_per_min == DEFAULT_LIMIT]}
