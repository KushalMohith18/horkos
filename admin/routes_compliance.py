"""GET /admin/v1/compliance/export: audit and decision evidence for the session company (docs/contracts.md section 11).

Company comes only from the verified session. Admin only, and the export itself is audited before it is read. The
report states what it does not prove: it is evidence of stored rows, not of compliance with any rule or law.
"""
from fastapi import APIRouter, Depends, Query, Request

from admin.auth import User, require_admin
from admin.routes_timeline import _storage_503

router = APIRouter()

NOT_PROVEN = [
    "Makes no claim that the product or the company is compliant with any law, standard or audit.",
    "Shows the stored rows only. It does not prove that no other rows exist or were never changed outside the database.",
    "Decisions are the gateway's record of each request. It does not show what the client or the API did after a decision.",
]


@router.get("/compliance/export")
async def export(request: Request, limit: int = Query(200, ge=1, le=500), user: User = Depends(require_admin)):
    store = request.app.state.store
    store.audit(user.company, user.username, "compliance.export", "compliance", f"limit={limit}")
    audit = _storage_503(store.audit_list, user.company, None, limit)
    decisions = _storage_503(store.events, user.company, None, None, None, limit)
    return {
        "company": user.company,
        "audit": audit,
        "decisions": decisions,
        "truncated": len(audit) == limit or len(decisions) == limit,  # a full page may have more rows behind it
        "does_not_prove": NOT_PROVEN,
    }
