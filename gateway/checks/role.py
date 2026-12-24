"""Role must be listed in the access-table row; protected fields may not be set by the client."""
from common.reasons import Reason
from gateway.context import Ctx, Result

PROTECTED_FIELDS = {"role", "owner", "owner_id", "company", "company_id", "tenant_id", "user_id"}


def _has_protected(value) -> bool:
    if isinstance(value, dict):
        return any(k.lower() in PROTECTED_FIELDS or _has_protected(v) for k, v in value.items())
    if isinstance(value, list):
        return any(_has_protected(v) for v in value)
    return False


async def check(ctx: Ctx) -> Result:
    rule = ctx.rule
    if rule is None or rule.public:
        return Result.ok()
    if ctx.claims is None or ctx.claims.role not in rule.roles:
        return Result.block(Reason.ROLE_DENIED, severity="high")
    # An approved admin role-change operation may carry "role"; every other request may not.
    admin_write = ctx.claims.role == "admin" and rule.path.startswith("/admin/") and rule.approved
    if not admin_write and _has_protected(ctx.json):
        return Result.block(Reason.FORBIDDEN_FIELD, severity="high")
    if not rule.approved:       # last, so alert mode still records the two findings above
        return Result.block(Reason.RULE_NOT_APPROVED)
    return Result.ok()
